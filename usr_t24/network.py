"""
USR TCP232-T24 UDP Network Transport & Communication Manager
"""

from contextlib import contextmanager
import ipaddress
import logging
import re
import socket
from typing import Any, Generator, List, Optional, Tuple

from .models import DeviceConfig, normalize_mac_address
from .protocol import (
    parse_usr_t24_response,
    build_usr_t24_write_packet,
    build_discovery_request_packet,
)

logger = logging.getLogger(__name__)


def get_available_interfaces() -> List[str]:
    """Get list of network interface names available on the system."""
    if hasattr(socket, "if_nameindex"):
        try:
            return [name for _, name in socket.if_nameindex()]
        except Exception:
            pass
    return []


def is_interface_name(val_str: Optional[str]) -> bool:
    """
    Check if a string corresponds to a local network interface name (e.g. eth0, wlan0, enp1s0, lo).
    
    Why:
    1. Primary Check: Queries dynamic system interface names via `socket.if_nameindex()`.
       If `if_nameindex()` is available (standard on Python 3.3+), any interface active on the OS
       (including custom names like bond0, usb0, lan0) matches line 44 directly.
    2. Fallback Regex: If `if_nameindex()` fails or returns empty (e.g. in restricted sandboxes),
       the regex serves as a fallback heuristic to recognize standard Linux interface patterns.
    Note: Explicit `--interface / -i` arguments bypass this check and bind directly to the given device.
    """
    if not val_str or is_valid_ipv4(val_str) or is_mac_address(val_str):
        return False
    val_clean = str(val_str).strip()
    interfaces = get_available_interfaces()
    if interfaces:
        return val_clean in interfaces
    # Fallback pattern heuristic if system interface enumeration is unavailable
    return bool(re.match(r"^(eth|wlan|wlp|enp|eno|ens|lo|veth|br|tap|tun|usb|bond|vlan|e1000g|lan|wan|docker)\d*.*$", val_clean, re.IGNORECASE))



def get_interface_ip(interface: str) -> Optional[str]:
    """Query local IPv4 address assigned to a network interface, returning None if unconfigured."""
    if not interface:
        return None
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        import fcntl
        import struct
        ifname_bytes = interface[:15].encode("utf-8")
        res = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", ifname_bytes))
        return socket.inet_ntoa(res[20:24])
    except Exception:
        return None
    finally:
        s.close()


def get_interface_broadcast(interface: str) -> Optional[str]:
    """Query IPv4 broadcast address assigned to a network interface, returning None if unavailable."""
    if not interface:
        return None
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        import fcntl
        import struct
        ifname_bytes = interface[:15].encode("utf-8")
        res = fcntl.ioctl(s.fileno(), 0x8919, struct.pack("256s", ifname_bytes))
        return socket.inet_ntoa(res[20:24])
    except Exception:
        return None
    finally:
        s.close()


def resolve_network_target(
    host_or_interface: Optional[str] = None,
    interface_arg: Optional[str] = None
) -> Tuple[Optional[str], Optional[str]]:
    """
    Resolve local IPv4 address and network interface name.
    
    Returns tuple of (local_ip, interface_name).
    If interface is specified or detected without an assigned IP, local_ip may be None.
    """
    interface: Optional[str] = None
    local_ip: Optional[str] = None

    if interface_arg:
        interface = interface_arg.strip()
        if host_or_interface and is_valid_ipv4(host_or_interface):
            local_ip = host_or_interface
        else:
            local_ip = get_interface_ip(interface)
        return local_ip, interface

    if host_or_interface:
        candidate = str(host_or_interface).strip()
        if is_interface_name(candidate):
            interface = candidate
            local_ip = get_interface_ip(interface)
            return local_ip, interface
        elif is_valid_ipv4(candidate):
            return candidate, None

    local_ip = autodetect_local_ip()
    return local_ip, None


def autodetect_local_ip() -> str:
    """Autodetect primary host local IPv4 address."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        try:
            ip = socket.gethostbyname(socket.gethostname())
        except Exception:
            ip = "127.0.0.1"
    finally:
        s.close()
    return ip


def get_broadcast_address(local_ip: Optional[str] = None, interface: Optional[str] = None) -> str:
    """Derive subnet broadcast address assuming a /24 subnet as fallback."""
    if interface:
        if_brd = get_interface_broadcast(interface)
        if if_brd and if_brd != "0.0.0.0":
            return if_brd
    if not local_ip:
        local_ip = autodetect_local_ip()
    try:
        network = ipaddress.IPv4Network(f"{local_ip}/255.255.255.0", strict=False)
        return str(network.broadcast_address)
    except Exception:
        return "255.255.255.255"


def is_valid_ipv4(ip_str: str) -> bool:
    try:
        ipaddress.IPv4Address(ip_str)
        return True
    except Exception:
        return False


def is_mac_address(val_str: str) -> bool:
    if not val_str:
        return False
    clean = str(val_str).replace(":", "").replace("-", "").replace(".", "").strip()
    return len(clean) == 12 and all(c in "0123456789abcdefABCDEF" for c in clean)


@contextmanager
def open_usr_udp_socket(
    port: int = 1500,
    timeout: float = 2.0,
    interface: Optional[str] = None
) -> Generator[socket.socket, None, None]:
    """Context manager for opening bound UDP broadcast socket, optionally attached to an interface."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

    if interface:
        if hasattr(socket, "SO_BINDTODEVICE"):
            try:
                sock.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_BINDTODEVICE,
                    interface.encode("utf-8")
                )
            except OSError as err:
                logger.warning("Failed binding socket to interface '%s': %s", interface, err)
        else:
            logger.warning("SO_BINDTODEVICE is not supported on this platform.")

    sock.settimeout(timeout)
    try:
        try:
            sock.bind(("0.0.0.0", port))
        except OSError:
            sock.bind(("0.0.0.0", 0))
        yield sock
    finally:
        sock.close()


def device_sort_key(dev: DeviceConfig):
    try:
        ip_obj = ipaddress.IPv4Address(dev.module_ip)
    except Exception:
        ip_obj = ipaddress.IPv4Address("0.0.0.0")
    return (ip_obj, dev.mac)


def discover_usr(
    local_ip: Optional[str] = None,
    interface: Optional[str] = None
) -> List[DeviceConfig]:
    """Broadcast UDP discovery probe and collect response packets from USR modules."""
    if local_ip and is_interface_name(local_ip) and not interface:
        local_ip, interface = resolve_network_target(None, local_ip)
    elif not local_ip and not interface:
        local_ip, interface = resolve_network_target(None, None)

    targets = ["255.255.255.255"]
    if interface:
        if_brd = get_interface_broadcast(interface)
        if if_brd and if_brd != "0.0.0.0" and if_brd not in targets:
            targets.append(if_brd)

    if local_ip and is_valid_ipv4(local_ip):
        subnet_bc = get_broadcast_address(local_ip)
        if subnet_bc not in targets:
            targets.append(subnet_bc)

    payload_t24 = build_discovery_request_packet()

    results: List[DeviceConfig] = []
    discovered_macs = set()

    with open_usr_udp_socket(port=1500, timeout=2.0, interface=interface) as sock:
        for target_ip in targets:
            try:
                sock.sendto(payload_t24, (target_ip, 1500))
            except OSError as err:
                logger.debug("Failed sending discovery request to %s: %s", target_ip, err)

        try:
            while True:
                data, addr = sock.recvfrom(1024)
                sender_ip = addr[0]
                if local_ip and (sender_ip == local_ip or sender_ip == "127.0.0.1"):
                    continue
                parsed = parse_usr_t24_response(data)
                if parsed and parsed.mac:
                    mac_key = parsed.mac.upper()
                    if mac_key not in discovered_macs:
                        discovered_macs.add(mac_key)
                        results.append(parsed)
        except socket.timeout:
            pass

    results.sort(key=device_sort_key)
    return results




def write_usr_config(
    local_ip: Optional[str] = None,
    device_info: Optional[DeviceConfig] = None,
    password_str: str = "110415",
    interface: Optional[str] = None
) -> bool:
    """Transmit write command packet over UDP port 1500 to target device."""
    if local_ip and is_interface_name(local_ip) and not interface:
        local_ip, interface = resolve_network_target(None, local_ip)

    if not device_info:
        return False

    target_ip = device_info.module_ip or "255.255.255.255"
    targets = [target_ip, "255.255.255.255"]
    if interface:
        if_brd = get_interface_broadcast(interface)
        if if_brd and if_brd != "0.0.0.0" and if_brd not in targets:
            targets.append(if_brd)
    if local_ip and is_valid_ipv4(local_ip):
        subnet_bc = get_broadcast_address(local_ip)
        if subnet_bc not in targets:
            targets.append(subnet_bc)

    packet = build_usr_t24_write_packet(device_info, password_str=password_str)
    acknowledged = False

    with open_usr_udp_socket(port=1500, timeout=2.0, interface=interface) as sock:
        for ip in targets:
            try:
                sock.sendto(packet, (ip, 1500))
            except OSError as err:
                logger.debug("Write sendto failure to %s: %s", ip, err)

        try:
            data, addr = sock.recvfrom(1024)
            if local_ip and (addr[0] == local_ip or addr[0] == "127.0.0.1"):
                pass
            else:
                acknowledged = True
        except socket.timeout:
            pass

    return acknowledged


def read_single_device(
    target_ip: str,
    local_ip: Optional[str] = None,
    interface: Optional[str] = None
) -> Optional[DeviceConfig]:
    """Query a specific module IP over UDP port 1500 and return its decoded configuration."""
    if local_ip and is_interface_name(local_ip) and not interface:
        local_ip, interface = resolve_network_target(None, local_ip)

    payload = build_discovery_request_packet()
    with open_usr_udp_socket(port=1500, timeout=2.0, interface=interface) as sock:
        try:
            sock.sendto(payload, (target_ip, 1500))
            data, addr = sock.recvfrom(1024)
            if data and len(data) >= 35:
                return parse_usr_t24_response(data)
        except OSError:
            pass
    return None


def resolve_target_device(
    target_arg: Any,
    local_ip: Optional[str] = None,
    interface: Optional[str] = None
) -> Optional[DeviceConfig]:
    """Resolve target device configuration by IP address, MAC address, or LAN discovery."""
    if not target_arg:
        return None

    if local_ip and is_interface_name(local_ip) and not interface:
        local_ip, interface = resolve_network_target(None, local_ip)

    if target_arg is True:
        results = discover_usr(local_ip, interface=interface)
        return results[0] if results else None

    target_str = str(target_arg).strip()

    if is_valid_ipv4(target_str):
        return read_single_device(target_str, local_ip, interface=interface)

    if is_mac_address(target_str):
        target_mac = normalize_mac_address(target_str)
        results = discover_usr(local_ip, interface=interface)
        for dev in results:
            if dev.mac.upper() == target_mac.upper():
                return dev

    return None

