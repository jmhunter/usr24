"""
USR TCP232-T24 Binary Packet Encoding & Decoding Engine
"""

import socket
import struct
from typing import Optional
from .models import DeviceConfig, SerialFraming, WorkMode, normalize_mac_address


def ip_to_le_bytes(ip_str: str) -> bytes:
    """Convert IPv4 address string into 4 little-endian bytes."""
    try:
        parts = [int(x) for x in ip_str.split(".")]
        if len(parts) == 4:
            return bytes(reversed(parts))
    except Exception:
        pass
    return b"\x00\x00\x00\x00"


def le_bytes_to_ip(b: bytes) -> str:
    """Convert 4 little-endian bytes into IPv4 address string."""
    if len(b) < 4:
        return "0.0.0.0"
    return f"{b[3]}.{b[2]}.{b[1]}.{b[0]}"


def parse_usr_t24_response(data: bytes) -> Optional[DeviceConfig]:
    """
    Parse 35-byte binary response frame from USR TCP232-T24 module.
    """
    if not data or len(data) < 35:
        return None

    # MAC Address (Bytes 0..5)
    mac = ":".join(f"{b:02X}" for b in data[0:6])

    # Version (Byte 6)
    ver_byte = data[6]
    version = f"{(ver_byte >> 4) & 0x0F}.{ver_byte & 0x0F}"

    # IP Addresses & Ports
    dest_ip = le_bytes_to_ip(data[7:11])
    dest_port = struct.unpack_from("<H", data, 11)[0]

    module_ip = le_bytes_to_ip(data[13:17])
    local_port = struct.unpack_from("<H", data, 17)[0]

    gateway = le_bytes_to_ip(data[19:23])

    # Work Mode (Byte 23)
    try:
        work_mode = WorkMode(data[23])
    except ValueError:
        work_mode = WorkMode.TCP_SERVER

    # Baud Rate (Bytes 24..26, 24-bit little-endian int)
    baud_rate = data[24] | (data[25] << 8) | (data[26] << 16)
    if baud_rate <= 0:
        baud_rate = 9600

    # Serial Framing (Byte 27)
    serial_fmt = SerialFraming.from_bitmask(data[27])

    # Subnet Mask (Bytes 31..34)
    subnet_mask = le_bytes_to_ip(data[31:35])

    return DeviceConfig(
        mac=mac,
        version=version,
        dest_ip=dest_ip,
        dest_port=dest_port,
        module_ip=module_ip,
        local_port=local_port,
        gateway=gateway,
        work_mode=work_mode,
        baud_rate=baud_rate,
        serial_format=serial_fmt,
        subnet_mask=subnet_mask,
        raw_data=bytes(data[:35])
    )


def build_usr_t24_write_packet(dev: DeviceConfig, password_str: str = "110415") -> bytes:
    """
    Construct exact 40-byte parameter write UDP packet for USR TCP232-T24:
    - Bytes 00..05 (6 B) : Target MAC Address
    - Bytes 06..11 (6 B) : ASCII Security Password (default "110415")
    - Bytes 12..39 (28 B): Parameter Payload (payload[7..34], omitting Version byte 6)
    """
    payload = bytearray(dev.raw_data if len(dev.raw_data) >= 35 else b"\x00" * 35)

    # 1. MAC Address (Bytes 0..5)
    mac_clean = normalize_mac_address(dev.mac).replace(":", "")
    if len(mac_clean) == 12:
        payload[0:6] = bytes.fromhex(mac_clean)

    # 2. Destination IP & Port (Bytes 7..12)
    payload[7:11] = ip_to_le_bytes(dev.dest_ip)
    payload[11:13] = struct.pack("<H", dev.dest_port & 0xFFFF)

    # 3. Module IP & Port (Bytes 13..18)
    payload[13:17] = ip_to_le_bytes(dev.module_ip)
    payload[17:19] = struct.pack("<H", dev.local_port & 0xFFFF)

    # 4. Gateway IP (Bytes 19..22)
    payload[19:23] = ip_to_le_bytes(dev.gateway)

    # 5. Work Mode (Byte 23)
    payload[23] = dev.work_mode.value

    # 6. Baud Rate (Bytes 24..26)
    baud = dev.baud_rate
    payload[24] = baud & 0xFF
    payload[25] = (baud >> 8) & 0xFF
    payload[26] = (baud >> 16) & 0xFF

    # 7. Serial Format Framing (Byte 27)
    payload[27] = dev.serial_format.to_bitmask()

    # 8. Magic / Checksum bytes (Bytes 29..30)
    payload[29:31] = b"\x01\x84"

    # 9. Subnet Mask (Bytes 31..34)
    payload[31:35] = ip_to_le_bytes(dev.subnet_mask)

    # Construct 40-byte Write Packet
    pwd_bytes = password_str.encode("utf-8")[:6].ljust(6, b"\x00")
    packet = payload[0:6] + pwd_bytes + payload[7:35]

    return bytes(packet[:40].ljust(40, b"\x00"))


def build_discovery_request_packet() -> bytes:
    """Build standard 40-byte UDP discovery request packet."""
    return bytes.fromhex("FF 01 01 02") + b"\x00" * 36
