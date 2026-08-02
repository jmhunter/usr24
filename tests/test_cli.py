"""
Unit Tests for USR TCP232-T24 Command Line Interface (CLI)
"""

import io
import json
import sys
import unittest
from unittest.mock import patch, MagicMock

from usr_t24.cli import main_cli
from usr_t24.models import DeviceConfig, WorkMode, SerialFraming


class TestCLI(unittest.TestCase):

    @patch("usr_t24.cli.resolve_target_device")
    @patch("sys.stdout", new_callable=io.StringIO)
    def test_cli_read_json(self, mock_stdout, mock_resolve):
        dev = DeviceConfig(
            mac="D8:B0:4C:11:22:33",
            module_ip="192.168.1.200",
            work_mode=WorkMode.TCP_SERVER
        )
        mock_resolve.return_value = dev

        test_args = ["usr24.py", "--read", "192.168.1.200", "--json"]
        with patch.object(sys, "argv", test_args):
            main_cli()

        output = mock_stdout.getvalue().strip()
        parsed_json = json.loads(output)
        self.assertEqual(parsed_json["mac"], "D8:B0:4C:11:22:33")
        self.assertEqual(parsed_json["module_ip"], "192.168.1.200")

    @patch("usr_t24.cli.write_usr_config")
    @patch("usr_t24.cli.resolve_target_device")
    def test_cli_write_overrides(self, mock_resolve, mock_write):
        mock_resolve.return_value = None
        mock_write.return_value = True

        test_args = [
            "usr24.py", "--write", "D8:B0:4C:11:22:33",
            "--ip", "192.168.1.201",
            "--baud", "115200",
            "--serial", "EVEN/8/1"
        ]
        with patch.object(sys, "argv", test_args):
            main_cli()

        self.assertTrue(mock_write.called)
        call_kwargs = mock_write.call_args.kwargs
        call_args = mock_write.call_args.args
        written_dev = call_kwargs.get("device_info") if "device_info" in call_kwargs else call_args[1]
        self.assertEqual(written_dev.mac, "D8:B0:4C:11:22:33")
        self.assertEqual(written_dev.module_ip, "192.168.1.201")
        self.assertEqual(written_dev.baud_rate, 115200)
        self.assertEqual(str(written_dev.serial_format), "EVEN/8/1")

    @patch("usr_t24.cli.discover_usr")
    def test_cli_interface_scan(self, mock_discover):
        mock_discover.return_value = []
        test_args = ["usr24.py", "--scan", "-i", "eth0"]
        with patch.object(sys, "argv", test_args):
            main_cli()
        mock_discover.assert_called_once()
        self.assertEqual(mock_discover.call_args.kwargs.get("interface"), "eth0")


    def test_cli_missing_mac_exits(self):
        test_args = ["usr24.py", "--write"]
        with patch.object(sys, "argv", test_args):
            with self.assertRaises(SystemExit) as cm:
                main_cli()
            self.assertEqual(cm.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
