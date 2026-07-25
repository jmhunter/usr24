"""
Unit Tests for USR TCP232-T24 Protocol Engine & Data Models
"""

import unittest
from usr_t24.models import DeviceConfig, SerialFraming, WorkMode, Parity, normalize_mac_address
from usr_t24.protocol import (
    parse_usr_t24_response,
    build_usr_t24_write_packet,
    ip_to_le_bytes,
    le_bytes_to_ip,
)


class TestModelsAndEncoders(unittest.TestCase):

    def test_normalize_mac_address(self):
        self.assertEqual(normalize_mac_address("d8b04c112233"), "D8:B0:4C:11:22:33")
        self.assertEqual(normalize_mac_address("D8-B0-4C-11-22-33"), "D8:B0:4C:11:22:33")
        self.assertEqual(normalize_mac_address("D8:B0:4C:11:22:33"), "D8:B0:4C:11:22:33")

    def test_ip_little_endian_conversion(self):
        # 192.168.1.200 -> C8 01 A8 C0 in hex (reversed: 200, 1, 168, 192)
        ip_bytes = ip_to_le_bytes("192.168.1.200")
        self.assertEqual(ip_bytes, bytes([200, 1, 168, 192]))
        self.assertEqual(le_bytes_to_ip(ip_bytes), "192.168.1.200")

    def test_serial_framing_bitmask(self):
        # NONE / 8 / 1 -> Data=3 (8b), Stop=0 (1s), Parity=0 (NONE) -> 0x03
        sf1 = SerialFraming(parity=Parity.NONE, data_bits=8, stop_bits=1)
        self.assertEqual(sf1.to_bitmask(), 0x03)
        self.assertEqual(str(SerialFraming.from_bitmask(0x03)), "NONE/8/1")

        # ODD / 7 / 2 -> Data=2 (7b), Stop=1 (2s, bit 2=1->4), Parity=1 (ODD, bit 3..5=1->8) -> 2|4|8 = 14 (0x0E)
        sf2 = SerialFraming(parity=Parity.ODD, data_bits=7, stop_bits=2)
        self.assertEqual(sf2.to_bitmask(), 0x0E)
        self.assertEqual(str(SerialFraming.from_bitmask(0x0E)), "ODD/7/2")

    def test_work_mode_conversion(self):
        self.assertEqual(WorkMode.from_str("TCP Server"), WorkMode.TCP_SERVER)
        self.assertEqual(WorkMode.from_str("tcp-client"), WorkMode.TCP_CLIENT)
        self.assertEqual(WorkMode.from_str("udp_server"), WorkMode.UDP_SERVER)
        self.assertEqual(WorkMode.from_str("UDP Client"), WorkMode.UDP_CLIENT)

    def test_parse_and_build_packet_roundtrip(self):
        # Construct synthetic 35-byte discovery response
        raw = bytearray(35)
        raw[0:6] = bytes.fromhex("D8B04C112233")
        raw[6] = 0x53  # v5.3
        raw[7:11] = ip_to_le_bytes("192.168.1.250")  # Dest IP
        raw[11:13] = (8234).to_bytes(2, "little")     # Dest Port
        raw[13:17] = ip_to_le_bytes("192.168.1.200")  # Module IP
        raw[17:19] = (8899).to_bytes(2, "little")     # Local Port
        raw[19:23] = ip_to_le_bytes("192.168.1.1")    # Gateway IP
        raw[23] = WorkMode.TCP_SERVER.value
        baud = 115200
        raw[24] = baud & 0xFF
        raw[25] = (baud >> 8) & 0xFF
        raw[26] = (baud >> 16) & 0xFF
        raw[27] = SerialFraming(parity=Parity.EVEN, data_bits=8, stop_bits=1).to_bitmask()
        raw[29:31] = b"\x01\x84"
        raw[31:35] = ip_to_le_bytes("255.255.255.0")

        parsed = parse_usr_t24_response(bytes(raw))
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.mac, "D8:B0:4C:11:22:33")
        self.assertEqual(parsed.version, "5.3")
        self.assertEqual(parsed.module_ip, "192.168.1.200")
        self.assertEqual(parsed.subnet_mask, "255.255.255.0")
        self.assertEqual(parsed.gateway, "192.168.1.1")
        self.assertEqual(parsed.dest_ip, "192.168.1.250")
        self.assertEqual(parsed.dest_port, 8234)
        self.assertEqual(parsed.local_port, 8899)
        self.assertEqual(parsed.baud_rate, 115200)
        self.assertEqual(str(parsed.serial_format), "EVEN/8/1")

        # Verify Write Packet Construction (40 Bytes)
        write_pkt = build_usr_t24_write_packet(parsed, password_str="110415")
        self.assertEqual(len(write_pkt), 40)
        self.assertEqual(write_pkt[0:6], bytes.fromhex("D8B04C112233"))
        self.assertEqual(write_pkt[6:12], b"110415")  # Default password ASCII


if __name__ == "__main__":
    unittest.main()
