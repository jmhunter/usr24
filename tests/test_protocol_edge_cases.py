"""
Unit Tests for USR TCP232-T24 Protocol Edge Cases & Malformed Packets
"""

import unittest
from usr_t24.models import DeviceConfig, SerialFraming, WorkMode, Parity
from usr_t24.protocol import (
    parse_usr_t24_response,
    build_usr_t24_write_packet,
    ip_to_le_bytes,
)


class TestProtocolEdgeCases(unittest.TestCase):

    def test_undersized_packets(self):
        self.assertIsNone(parse_usr_t24_response(b""))
        self.assertIsNone(parse_usr_t24_response(b"\x00" * 10))
        self.assertIsNone(parse_usr_t24_response(b"\x00" * 34))

    def test_out_of_bounds_bitmask_fallbacks(self):
        raw = bytearray(35)
        raw[0:6] = bytes.fromhex("D8B04C112233")
        raw[6] = 0x53
        raw[7:11] = ip_to_le_bytes("192.168.1.250")
        raw[13:17] = ip_to_le_bytes("192.168.1.200")
        raw[19:23] = ip_to_le_bytes("192.168.1.1")

        # Set invalid work mode 0xFF (255)
        raw[23] = 0xFF
        # Set unknown parity bitmask value
        raw[27] = 0b00100011  # Parity code 4 (unknown) -> fallback to NONE

        parsed = parse_usr_t24_response(bytes(raw))
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.work_mode, WorkMode.TCP_SERVER)
        self.assertEqual(parsed.serial_format.parity, Parity.NONE)

    def test_zero_baud_rate_fallback(self):
        raw = bytearray(35)
        raw[0:6] = bytes.fromhex("D8B04C112233")
        raw[24:27] = b"\x00\x00\x00"  # 0 baud rate
        parsed = parse_usr_t24_response(bytes(raw))
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.baud_rate, 9600)

    def test_high_baud_rate(self):
        raw = bytearray(35)
        raw[0:6] = bytes.fromhex("D8B04C112233")
        baud = 790000
        raw[24] = baud & 0xFF
        raw[25] = (baud >> 8) & 0xFF
        raw[26] = (baud >> 16) & 0xFF
        parsed = parse_usr_t24_response(bytes(raw))
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.baud_rate, 790000)

    def test_password_padding_and_truncation(self):
        dev = DeviceConfig(mac="D8:B0:4C:11:22:33")
        
        # Test short password (padded with 0x00)
        pkt_short = build_usr_t24_write_packet(dev, password_str="123")
        self.assertEqual(pkt_short[6:12], b"123\x00\x00\x00")

        # Test long password (truncated to 6 bytes)
        pkt_long = build_usr_t24_write_packet(dev, password_str="1234567890")
        self.assertEqual(pkt_long[6:12], b"123456")


if __name__ == "__main__":
    unittest.main()
