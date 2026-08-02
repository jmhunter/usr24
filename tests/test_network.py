"""
Unit Tests for USR TCP232-T24 Network Helper Utilities & Resolvers
"""

import unittest
from unittest.mock import patch, MagicMock

from usr_t24.models import DeviceConfig
from usr_t24.network import (
    is_valid_ipv4,
    is_mac_address,
    resolve_target_device,
    device_sort_key,
)


class TestNetworkUtilities(unittest.TestCase):

    def test_is_valid_ipv4(self):
        self.assertTrue(is_valid_ipv4("192.168.1.1"))
        self.assertTrue(is_valid_ipv4("10.0.0.254"))
        self.assertFalse(is_valid_ipv4("256.1.1.1"))
        self.assertFalse(is_valid_ipv4("192.168.1"))
        self.assertFalse(is_valid_ipv4("invalid_ip"))

    def test_is_mac_address(self):
        self.assertTrue(is_mac_address("D8:B0:4C:11:22:33"))
        self.assertTrue(is_mac_address("d8b04c112233"))
        self.assertTrue(is_mac_address("D8-B0-4C-11-22-33"))
        self.assertFalse(is_mac_address("D8:B0:4C:11:22"))
        self.assertFalse(is_mac_address("INVALID_MAC"))

    def test_device_sort_key(self):
        dev1 = DeviceConfig(mac="AA:AA:AA:AA:AA:AA", module_ip="192.168.1.50")
        dev2 = DeviceConfig(mac="BB:BB:BB:BB:BB:BB", module_ip="192.168.1.5")
        devices = [dev1, dev2]
        devices.sort(key=device_sort_key)
        # 192.168.1.5 comes before 192.168.1.50 numerically
        self.assertEqual(devices[0].module_ip, "192.168.1.5")
        self.assertEqual(devices[1].module_ip, "192.168.1.50")

    @patch("usr_t24.network.read_single_device")
    def test_resolve_by_ip(self, mock_read):
        dev = DeviceConfig(mac="D8:B0:4C:11:22:33", module_ip="192.168.1.200")
        mock_read.return_value = dev

        result = resolve_target_device("192.168.1.200")
        self.assertEqual(result, dev)
        mock_read.assert_called_with("192.168.1.200", None, interface=None)

    @patch("usr_t24.network.discover_usr")
    def test_resolve_by_mac(self, mock_discover):
        dev1 = DeviceConfig(mac="D8:B0:4C:11:22:11", module_ip="192.168.1.101")
        dev2 = DeviceConfig(mac="D8:B0:4C:11:22:33", module_ip="192.168.1.102")
        mock_discover.return_value = [dev1, dev2]

        result = resolve_target_device("D8:B0:4C:11:22:33")
        self.assertEqual(result, dev2)

    @patch("usr_t24.network.discover_usr")
    def test_resolve_auto_scan(self, mock_discover):
        dev = DeviceConfig(mac="D8:B0:4C:11:22:33", module_ip="192.168.1.200")
        mock_discover.return_value = [dev]

        result = resolve_target_device(True)
        self.assertEqual(result, dev)

    def test_is_interface_name(self):
        from usr_t24.network import is_interface_name
        self.assertTrue(is_interface_name("lo") or is_interface_name("eth0") or is_interface_name("wlan0"))
        self.assertFalse(is_interface_name("192.168.1.1"))
        self.assertFalse(is_interface_name("D8:B0:4C:11:22:33"))

    def test_resolve_network_target_interface(self):
        from usr_t24.network import resolve_network_target
        local_ip, iface = resolve_network_target("eth0")
        self.assertEqual(iface, "eth0")
        local_ip_explicit, iface_explicit = resolve_network_target("192.168.1.100", "eth0")
        self.assertEqual(local_ip_explicit, "192.168.1.100")
        self.assertEqual(iface_explicit, "eth0")


if __name__ == "__main__":
    unittest.main()

