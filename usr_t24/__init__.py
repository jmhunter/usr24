"""
USR TCP232-T24 Configuration Utility & Protocol Specification Package
"""

from .models import DeviceConfig, SerialFraming, WorkMode, Parity
from .protocol import parse_usr_t24_response, build_usr_t24_write_packet, build_discovery_request_packet
from .network import (
    discover_usr,
    write_usr_config,
    read_single_device,
    resolve_target_device,
    autodetect_local_ip,
    resolve_network_target,
    is_interface_name,
    get_interface_ip,
    get_available_interfaces,
)

__version__ = "5.3.0"
__author__ = "Jonathan Hunter"

__all__ = [
    "DeviceConfig",
    "SerialFraming",
    "WorkMode",
    "Parity",
    "parse_usr_t24_response",
    "build_usr_t24_write_packet",
    "build_discovery_request_packet",
    "discover_usr",
    "write_usr_config",
    "read_single_device",
    "resolve_target_device",
    "autodetect_local_ip",
    "resolve_network_target",
    "is_interface_name",
    "get_interface_ip",
    "get_available_interfaces",
]

