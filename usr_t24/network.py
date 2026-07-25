"""
USR TCP232-T24 UDP Network Transport & Communication Manager
"""

from contextlib import contextmanager
import ipaddress
import logging
import socket
from typing import Any, Generator, List, Optional

from .models import DeviceConfig, normalize_mac_address
from .protocol import (
    parse_usr_t24_response,
    build_usr_t24_write_packet,
    build_discovery_request_packet,
)

logger = logging.getLogger(__name__)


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


def get_broadcast_address(local_ip: Optional[str] = None) -> str:
    """Derive subnet broadcast address assuming a /24 subnet as fallback."""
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
def open_usr_udp_socket(port: int = 1500, timeout: float = 2.0) -> Generator[socket.socket, None, None]:
    """Context manager for opening bound UDP broadcast socket."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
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


def discover_usr(local_ip: Optional[str] = None) -> List[DeviceConfig]:
    """Broadcast UDP discovery probe and collect response packets from USR modules."""
    if not local_ip:
        local_ip = autodetect_local_ip()

    subnet_bc = get_broadcast_address(local_ip)
    targets = ["255.255.255.255", subnet_bc]
    payload_t24 = build_discovery_request_packet()

    results: List[DeviceConfig] = []
    discovered_macs = set()

    with open_usr_udp_socket(port=1500, timeout=2.0) as sock:
        for target_ip in targets:
            try:
                sock.sendto(payload_t24, (target_ip, 1500))
            except OSError as err:
                logger.debug("Failed sending discovery request to %s: %s", target_ip, err)

        try:
            while True:
                data, addr = sock.recvfrom(1024)
                sender_ip = addr[0]
                if sender_ip == local_ip or sender_ip == "127.0.0.1":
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


def write_usr_config(local_ip: str, device_info: DeviceConfig, password_str: str = "110415") -> bool:
    """Transmit write command packet over UDP port 1500 to target device."""
    target_ip = device_info.module_ip or "255.255.255.255"
    subnet_bc = get_broadcast_address(local_ip)
    targets = [target_ip, "255.255.255.255", subnet_bc]

    packet = build_usr_t24_write_packet(device_info, password_str=password_str)
    acknowledged = False

    with open_usr_udp_socket(port=1500, timeout=2.0) as sock:
        for ip in targets:
            try:
                sock.sendto(packet, (ip, 1500))
            except OSError as err:
                logger.debug("Write sendto failure to %s: %s", ip, err)

        try:
            data, addr = sock.recvfrom(1024)
            if addr[0] != local_ip and addr[0] != "127.0.0.1":
                acknowledged = True
        except socket.timeout:
            pass

    return acknowledged


def read_single_device(target_ip: str, local_ip: Optional[str] = None) -> Optional[DeviceConfig]:
    """Query a specific module IP over UDP port 1500 and return its decoded configuration."""
    payload = build_discovery_request_packet()
    with open_usr_udp_socket(port=1500, timeout=2.0) as sock:
        try:
            sock.sendto(payload, (target_ip, 1500))
            data, addr = sock.recvfrom(1024)
            if data and len(data) >= 35:
                return parse_usr_t24_response(data)
        except OSError:
            pass
    return None


def resolve_target_device(target_arg: Any, local_ip: Optional[str] = None) -> Optional[DeviceConfig]:
    """Resolve target device configuration by IP address, MAC address, or LAN discovery."""
    if not target_arg:
        return None

    if target_arg is True:
        results = discover_usr(local_ip)
        return results[0] if results else None

    target_str = str(target_arg).strip()

    if is_valid_ipv4(target_str):
        return read_single_device(target_str, local_ip)

    if is_mac_address(target_str):
        target_mac = normalize_mac_address(target_str)
        results = discover_usr(local_ip)
        for dev in results:
            if dev.mac.upper() == target_mac.upper():
                return dev

    return None
