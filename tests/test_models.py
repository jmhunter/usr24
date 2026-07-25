"""
Unit Tests for USR TCP232-T24 Data Models & Serialization
"""

import unittest
from usr_t24.models import DeviceConfig, SerialFraming, WorkMode, Parity, normalize_mac_address


class TestDataModels(unittest.TestCase):

    def test_serial_framing_parsing(self):
        sf1 = SerialFraming.from_str("EVEN/7/2")
        self.assertEqual(sf1.parity, Parity.EVEN)
        self.assertEqual(sf1.data_bits, 7)
        self.assertEqual(sf1.stop_bits, 2)
        self.assertEqual(str(sf1), "EVEN/7/2")

        sf2 = SerialFraming.from_str("SPACE/5/1")
        self.assertEqual(sf2.parity, Parity.SPACE)
        self.assertEqual(sf2.data_bits, 5)
        self.assertEqual(sf2.stop_bits, 1)

        # Malformed fallback defaults to NONE/8/1
        sf3 = SerialFraming.from_str("INVALID")
        self.assertEqual(sf3.parity, Parity.NONE)
        self.assertEqual(sf3.data_bits, 8)
        self.assertEqual(sf3.stop_bits, 1)

    def test_device_config_dictionary_roundtrip(self):
        dev = DeviceConfig(
            mac="D8:B0:4C:11:22:33",
            module_ip="192.168.1.150",
            subnet_mask="255.255.255.0",
            gateway="192.168.1.1",
            local_port=8899,
            work_mode=WorkMode.TCP_CLIENT,
            dest_ip="192.168.1.250",
            dest_port=8234,
            baud_rate=115200,
            serial_format=SerialFraming.from_str("ODD/8/1")
        )

        d = dev.to_dict()
        self.assertEqual(d["mac"], "D8:B0:4C:11:22:33")
        self.assertEqual(d["work_mode"], "TCP Client")
        self.assertEqual(d["serial_format"], "ODD/8/1")

        reconstructed = DeviceConfig.from_dict(d)
        self.assertEqual(reconstructed.mac, dev.mac)
        self.assertEqual(reconstructed.module_ip, dev.module_ip)
        self.assertEqual(reconstructed.work_mode, dev.work_mode)
        self.assertEqual(str(reconstructed.serial_format), str(dev.serial_format))

    def test_to_cli_write_cmd(self):
        dev = DeviceConfig(
            mac="D8:B0:4C:11:22:33",
            module_ip="192.168.1.200",
            work_mode=WorkMode.TCP_SERVER,
            baud_rate=9600
        )
        cmd = dev.to_cli_write_cmd()
        self.assertIn("--write D8:B0:4C:11:22:33", cmd)
        self.assertIn("--ip 192.168.1.200", cmd)
        self.assertIn('--mode "TCP Server"', cmd)
        self.assertIn("--baud 9600", cmd)


if __name__ == "__main__":
    unittest.main()
