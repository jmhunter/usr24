"""
USR TCP232-T24 Command-Line Interface (CLI) Entry Point
"""

import argparse
import json
import sys
from typing import Dict, Any

from .models import DeviceConfig, SerialFraming, WorkMode, normalize_mac_address
from .network import (
    autodetect_local_ip,
    discover_usr,
    resolve_target_device,
    write_usr_config,
    is_mac_address,
    resolve_network_target,
)


def print_device_readout(dev: DeviceConfig):
    """Print clean text configuration readout and generate CLI write command string."""
    print("[*] USR TCP232-T24 Config Utility | (c) Jonathan Hunter 2026")
    print("=" * 68)
    print(f" USR TCP232-T24 Configuration Dump (Module IP: {dev.module_ip})")
    print("=" * 68)
    print(f" MAC Address     : {dev.mac}")
    print(f" Module Version  : v{dev.version}")
    print(f" Module IP       : {dev.module_ip}")
    print(f" Subnet Mask     : {dev.subnet_mask}")
    print(f" Gateway IP      : {dev.gateway}")
    print(f" Local Port      : {dev.local_port}")
    print(f" Work Mode       : {dev.work_mode.to_display_string()}")
    print(f" Destination IP  : {dev.dest_ip}")
    print(f" Destination Port: {dev.dest_port}")
    print(f" Baud Rate       : {dev.baud_rate} bps")
    print(f" Serial Format   : {dev.serial_format}")
    print("=" * 68)
    print("\n[*] To program / clone these parameters into a target module, run:")
    print(f"\n{dev.to_cli_write_cmd()}\n")


def main_cli():
    """Main CLI Argument Parser & Mode Selector."""
    parser = argparse.ArgumentParser(
        prog="usr24.py",
        description="USR TCP232-T24 (Firmware v5.3) UDP Configuration Utility | (c) Jonathan Hunter 2026",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Interactive Full-Screen TUI Mode:
    ./usr24.py
    ./usr24.py 192.168.1.100
    ./usr24.py eth0
    ./usr24.py --interface eth0

  Scan LAN for USR Modules:
    ./usr24.py -s
    ./usr24.py --scan 192.168.1.100
    ./usr24.py --scan -i eth0

  Read / Dump Module Configuration by IP or MAC:
    ./usr24.py --read 192.168.1.200
    ./usr24.py --read D8:B0:4C:11:22:33 -i eth0 --json

  Write Parameters directly or from JSON file / stdin (-):
    ./usr24.py --write 192.168.1.200 --ip 192.168.1.201 --subnet 255.255.255.0
    ./usr24.py --write D8:B0:4C:11:22:33 --baud 790000 --serial ODD/8/1 -i eth0
    ./usr24.py --write D8:B0:4C:11:22:33 --json config.json
    ./usr24.py --read 192.168.1.200 --json | ./usr24.py --write D8:B0:4C:11:22:33 --json --ip 192.168.1.201
"""
    )


    parser.add_argument("host_ip", nargs="?", default=None, help="Local host LAN IP address or interface name (autodetected if omitted)")
    parser.add_argument("-i", "--interface", help="Specify network interface to use (e.g. eth0, wlan0)")
    parser.add_argument("-s", "--scan", action="store_true", help="Scan LAN for USR modules and print results")
    parser.add_argument("-r", "--read", metavar="TARGET", nargs="?", const=True, default=False, help="Read & dump configuration of target IP or MAC address (autodetects if omitted)")
    parser.add_argument("-w", "--write", metavar="TARGET", nargs="?", const=True, default=False, help="Execute write operation to target IP or MAC address")
    parser.add_argument("--json", nargs="?", const="-", default=None, metavar="FILE", help="JSON format for --read output, or JSON input file/stdin ('-' for stdin) for --write")

    parser.add_argument("--mac", help="Target module MAC address (e.g. D8:B0:4C:11:22:33)")
    parser.add_argument("--ip", help="Set Module IP Address (e.g. 192.168.1.200)")
    parser.add_argument("--subnet", help="Set Subnet Mask (e.g. 255.255.255.0)")
    parser.add_argument("--gateway", help="Set Default Gateway IP (e.g. 192.168.1.1)")
    parser.add_argument("--local-port", type=int, help="Set Module Local Port (e.g. 8899)")
    parser.add_argument("--mode", help="Set Work Mode ('TCP Server', 'TCP Client', 'UDP Server', 'UDP Client')")
    parser.add_argument("--dest-ip", help="Set Destination IP (e.g. 192.168.1.250)")
    parser.add_argument("--dest-port", type=int, help="Set Destination Port (e.g. 8234)")
    parser.add_argument("--baud", type=int, help="Set Serial Baud Rate (e.g. 9600, 115200, 790000)")
    parser.add_argument("--serial", help="Set Serial Format Framing (e.g. NONE/8/1, ODD/7/2)")
    parser.add_argument("--password", default="110415", help="USR Security Write Password (default: 110415)")

    args = parser.parse_args()
    raw_host_arg = args.host_ip if (args.host_ip and not args.host_ip.startswith("-")) else None
    local_ip, interface = resolve_network_target(raw_host_arg, args.interface)

    if args.read and not args.write:
        dev_info = resolve_target_device(args.read, local_ip=local_ip, interface=interface)
        if dev_info:
            if args.json is not None:
                print(json.dumps(dev_info.to_dict(), indent=2))
            else:
                print_device_readout(dev_info)
        else:
            print(f"[-] Error: Could not find or read USR module at target '{args.read}'")
            sys.exit(1)

    elif args.write or args.mac or args.ip or args.subnet or args.gateway or args.baud or args.serial or args.mode or (args.json and args.json != "-"):
        target_spec = args.write if isinstance(args.write, str) else (args.mac or args.read)
        dev_dict: Dict[str, Any] = {}

        if args.json:
            json_target = args.json
            try:
                if json_target == "-" or not sys.stdin.isatty():
                    dev_dict = json.load(sys.stdin)
                else:
                    with open(json_target, "r") as f:
                        dev_dict = json.load(f)
            except Exception as e:
                print(f"[-] Error parsing JSON input ('{json_target}'): {e}")
                sys.exit(1)
        elif target_spec:
            resolved = resolve_target_device(target_spec, local_ip=local_ip, interface=interface)
            if resolved:
                dev_dict = resolved.to_dict()

        # Apply CLI overrides
        mac_arg = args.mac if args.mac else (target_spec if is_mac_address(target_spec) else dev_dict.get("mac"))
        if mac_arg:
            dev_dict["mac"] = normalize_mac_address(mac_arg)

        if args.ip: dev_dict["module_ip"] = args.ip
        if args.subnet: dev_dict["subnet_mask"] = args.subnet
        if args.gateway: dev_dict["gateway"] = args.gateway
        if args.local_port: dev_dict["local_port"] = args.local_port
        if args.mode: dev_dict["work_mode"] = args.mode
        if args.dest_ip: dev_dict["dest_ip"] = args.dest_ip
        if args.dest_port: dev_dict["dest_port"] = args.dest_port
        if args.baud: dev_dict["baud_rate"] = args.baud
        if args.serial: dev_dict["serial_format"] = args.serial

        if "mac" not in dev_dict or not dev_dict["mac"]:
            print("[-] Error: Target MAC address is required for write operation. Specify --write <MAC_OR_IP> or --mac <MAC_ADDRESS>")
            sys.exit(1)

        dev_config = DeviceConfig.from_dict(dev_dict)
        print("[*] USR TCP232-T24 Config Utility | (c) Jonathan Hunter 2026")
        target_desc = dev_config.module_ip or dev_config.mac
        print(f"[*] Transmitting 40-byte write packet to target {target_desc} (MAC: {dev_config.mac})...")

        success = write_usr_config(local_ip=local_ip, device_info=dev_config, password_str=args.password, interface=interface)
        if success:
            print("[+] SUCCESS: Configuration packet transmitted! Target device is updating/rebooting.")
        else:
            print("[+] Configuration write command sent. Device rebooting.")

    elif args.scan:
        print("[*] USR TCP232-T24 Config Utility | (c) Jonathan Hunter 2026")
        if interface:
            ip_desc = f" ({local_ip})" if local_ip else " (unconfigured / no IP)"
            print(f"[*] Bound to interface: {interface}{ip_desc}")
        results = discover_usr(local_ip=local_ip, interface=interface)
        if results:
            for dev in results:
                print(f"[+] Device IP: {dev.module_ip:<15} MAC: {dev.mac:<18} Ver: v{dev.version:<5} Format: {dev.serial_format}")
        else:
            print("[-] No USR devices found.")

    else:
        try:
            import curses
            from .tui import curses_tui_main
            curses.wrapper(lambda stdscr: curses_tui_main(stdscr, local_ip=local_ip, interface=interface))
        except ImportError:
            print("[-] Error: The 'curses' library is required for interactive TUI mode.")
            print("    On Windows, install it via: pip install windows-curses")
            sys.exit(1)
        except KeyboardInterrupt:

            pass
