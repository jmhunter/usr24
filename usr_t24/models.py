"""
USR TCP232-T24 Data Models & Enumerations
"""

from dataclasses import dataclass, field
from enum import IntEnum
import ipaddress
from typing import Dict, Any, Optional

class WorkMode(IntEnum):
    UDP_CLIENT = 0
    TCP_CLIENT = 1
    UDP_SERVER = 2
    TCP_SERVER = 3

    @classmethod
    def from_str(cls, val: str) -> "WorkMode":
        if not val:
            return cls.TCP_SERVER
        clean = val.lower().replace("-", "").replace("_", "").replace(" ", "")
        if "client" in clean and "udp" in clean:
            return cls.UDP_CLIENT
        if "server" in clean and "udp" in clean:
            return cls.UDP_SERVER
        if "client" in clean:
            return cls.TCP_CLIENT
        if "server" in clean:
            return cls.TCP_SERVER
        return cls.TCP_SERVER

    def to_display_string(self) -> str:
        names = {
            WorkMode.TCP_SERVER: "TCP Server",
            WorkMode.TCP_CLIENT: "TCP Client",
            WorkMode.UDP_SERVER: "UDP Server",
            WorkMode.UDP_CLIENT: "UDP Client",
        }
        return names.get(self, "TCP Server")


class Parity(IntEnum):
    NONE = 0
    ODD = 1
    EVEN = 3
    MARK = 5
    SPACE = 7

    @classmethod
    def from_str(cls, val: str) -> "Parity":
        val_upper = str(val).upper().strip()
        mapping = {
            "NONE": cls.NONE,
            "ODD": cls.ODD,
            "EVEN": cls.EVEN,
            "MARK": cls.MARK,
            "SPACE": cls.SPACE
        }
        return mapping.get(val_upper, cls.NONE)


@dataclass
class SerialFraming:
    parity: Parity = Parity.NONE
    data_bits: int = 8  # 5..8
    stop_bits: int = 1  # 1..2

    @classmethod
    def from_str(cls, fmt_str: str) -> "SerialFraming":
        parts = str(fmt_str).split("/")
        par_str = parts[0].upper() if len(parts) > 0 else "NONE"
        db = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 8
        sb = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 1
        return cls(
            parity=Parity.from_str(par_str),
            data_bits=max(5, min(8, db)),
            stop_bits=2 if sb == 2 else 1
        )

    def to_bitmask(self) -> int:
        db_val = (self.data_bits - 5) & 0x03
        sb_val = 1 if self.stop_bits == 2 else 0
        p_val = self.parity.value & 0x07
        return db_val | (sb_val << 2) | (p_val << 3)

    @classmethod
    def from_bitmask(cls, byte_val: int) -> "SerialFraming":
        d_bits = (byte_val & 0x03) + 5
        s_bits = 2 if ((byte_val >> 2) & 0x01) else 1
        p_val = (byte_val >> 3) & 0x07
        try:
            parity = Parity(p_val)
        except ValueError:
            parity = Parity.NONE
        return cls(parity=parity, data_bits=d_bits, stop_bits=s_bits)

    def __str__(self) -> str:
        return f"{self.parity.name}/{self.data_bits}/{self.stop_bits}"


def normalize_mac_address(mac_raw: str) -> str:
    """Clean MAC address string to standard format (e.g. D8:B0:4C:11:22:33)."""
    if not mac_raw:
        return ""
    clean = mac_raw.replace(":", "").replace("-", "").replace(".", "").strip()
    if len(clean) == 12:
        return ":".join(clean[i:i+2].upper() for i in range(0, 12, 2))
    return mac_raw.upper()


@dataclass
class DeviceConfig:
    mac: str
    version: str = "5.3"
    dest_ip: str = "192.168.1.250"
    dest_port: int = 8234
    module_ip: str = "192.168.1.200"
    local_port: int = 8899
    gateway: str = "192.168.1.1"
    work_mode: WorkMode = WorkMode.TCP_SERVER
    baud_rate: int = 9600
    serial_format: SerialFraming = field(default_factory=SerialFraming)
    subnet_mask: str = "255.255.255.0"
    raw_data: bytes = field(default_factory=lambda: b"\x00" * 35)

    def __post_init__(self):
        self.mac = normalize_mac_address(self.mac)

    def to_dict(self) -> Dict[str, Any]:
        """Export as dictionary matching historic parsing layout."""
        return {
            "mac": self.mac,
            "version": self.version,
            "dest_ip": self.dest_ip,
            "dest_port": self.dest_port,
            "module_ip": self.module_ip,
            "local_port": self.local_port,
            "gateway": self.gateway,
            "work_mode": self.work_mode.to_display_string(),
            "baud_rate": self.baud_rate,
            "serial_format": str(self.serial_format),
            "subnet_mask": self.subnet_mask,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any], raw_data: Optional[bytes] = None) -> "DeviceConfig":
        mac = normalize_mac_address(data.get("mac", ""))
        work_mode = WorkMode.from_str(data.get("work_mode", "TCP Server"))
        serial_fmt = SerialFraming.from_str(data.get("serial_format", "NONE/8/1"))
        
        return cls(
            mac=mac,
            version=str(data.get("version", "5.3")),
            dest_ip=str(data.get("dest_ip", "192.168.1.250")),
            dest_port=int(data.get("dest_port", 8234)),
            module_ip=str(data.get("module_ip", "192.168.1.200")),
            local_port=int(data.get("local_port", 8899)),
            gateway=str(data.get("gateway", "192.168.1.1")),
            work_mode=work_mode,
            baud_rate=int(data.get("baud_rate", 9600)),
            serial_format=serial_fmt,
            subnet_mask=str(data.get("subnet_mask", "255.255.255.0")),
            raw_data=raw_data if raw_data else b"\x00" * 35
        )

    def to_cli_write_cmd(self) -> str:
        return (
            f"./usr24.py --write {self.mac} "
            f"--ip {self.module_ip} "
            f"--subnet {self.subnet_mask} "
            f"--gateway {self.gateway} "
            f"--local-port {self.local_port} "
            f"--mode \"{self.work_mode.to_display_string()}\" "
            f"--dest-ip {self.dest_ip} "
            f"--dest-port {self.dest_port} "
            f"--baud {self.baud_rate} "
            f"--serial {self.serial_format}"
        )
