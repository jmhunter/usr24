#!/usr/bin/env python3
"""
====================================================================================
 USR TCP232-T24 (Firmware v5.3) UDP Configuration Utility & Protocol Specification
 Written by Jonathan Hunter (2026)
 Copyright (c) Jonathan Hunter 2026. All rights reserved.
====================================================================================




1. Discovery Response Packet Structure (35 Bytes over UDP Port 1500):
------------------------------------------------------------------------------------
Byte Offset | Field Name       | Size | Description & Bitmask Logic
------------+------------------+------+---------------------------------------------
00 .. 05    | MAC Address      | 6 B  | Big-endian 6-byte MAC (e.g., D8:B0:4C:11:22:33)
06          | Module Version   | 1 B  | High Nibble = Major, Low Nibble = Minor
            |                  |      | Example: 0x53 -> Major (0x53>>4)=5, Minor (0x53&0x0F)=3 => v5.3
07 .. 10    | Destination IP   | 4 B  | Little-endian IPv4 Bytes (e.g., FA.01.A8.C0 -> 192.168.1.250)
11 .. 12    | Destination Port | 2 B  | Little-endian 16-bit int: data[11] | (data[12] << 8)
13 .. 16    | Module IP        | 4 B  | Little-endian IPv4 Bytes (e.g., C8.01.A8.C0 -> 192.168.1.200)
17 .. 18    | Module Local Port| 2 B  | Little-endian 16-bit int: data[17] | (data[18] << 8)
19 .. 22    | Gateway IP       | 4 B  | Little-endian IPv4 Bytes (e.g., 01.01.A8.C0 -> 192.168.1.1)
23          | Work Mode        | 1 B  | 3=TCP Server (0x03), 1=TCP Client (0x01), 2=UDP Server (0x02), 0=UDP Client (0x00)
24 .. 26    | Baud Rate        | 3 B  | 24-bit Little-endian Int: data[24] | (data[25]<<8) | (data[26]<<16) (e.g., F0 0D 0C -> 790000 bps)

27          | Serial Framing   | 1 B  | Bitmask Layout:
            |                  |      |   Bits [1..0] : Data Bits - 5 (0x00=5b, 0x01=6b, 0x02=7b, 0x03=8b)
            |                  |      |   Bit [2]     : Stop Bits (0=1 Stop Bit, 1=2 Stop Bits)
            |                  |      |   Bits [5..3] : Parity (0=NONE, 1=ODD, 3=EVEN, 5=MARK, 7=SPACE)
28          | Reserved / Flags | 1 B  | Mode extension flag (Raw hex 0x00)
31 .. 34    | Subnet Mask      | 4 B  | Little-endian IPv4 Bytes: data[34].data[33].data[32].data[31] (e.g., 00 00 80 FF -> 255.128.0.0)



2. Write Parameter Command Packet Structure (40 Bytes over UDP Port 1500):
------------------------------------------------------------------------------------
Byte Offset | Field Name       | Size | Source / Value
------------+------------------+------+---------------------------------------------
00 .. 05    | Target MAC Addr  | 6 B  | Target Device MAC (data[0..5])
06 .. 11    | Security Password| 6 B  | ASCII Password (default "110415" -> 0x31 0x31 0x30 0x34 0x31 0x35)
12 .. 39    | Parameter Payload| 28 B | Discovery payload data[7..34] (omitting Version byte 6)
====================================================================================
"""

import socket
import sys
import copy
import ipaddress
import curses

def autodetect_local_ip():
    """Autodetect host's primary local LAN IPv4 address dynamically."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Instant socket route query (0 network traffic generated) to find local interface IP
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


def get_broadcast_address(local_ip=None):
    """Derive subnet broadcast address assuming a /24 subnet as fallback."""
    if not local_ip:
        local_ip = autodetect_local_ip()
    try:
        network = ipaddress.IPv4Network(f"{local_ip}/255.255.255.0", strict=False)
        return str(network.broadcast_address)
    except Exception:
        return "255.255.255.255"



def is_valid_ipv4(ip_str):
    try:
        ipaddress.IPv4Address(ip_str)
        return True
    except Exception:
        return False

def parse_usr_t24_response(data):
    """Parse all fields of the 35-byte USR-TCP232-T24 binary discovery packet with exact byte alignment."""
    if len(data) < 35:
        return None

    info = {"raw_data": bytes(data)}

    # 1. MAC address (Bytes 0..5)
    info["mac"] = ":".join(f"{b:02X}" for b in data[0:6])
    
    # 2. Destination IP Address (Bytes 7..10, little-endian)
    dest_ip_bytes = data[7:11]
    info["dest_ip"] = f"{dest_ip_bytes[3]}.{dest_ip_bytes[2]}.{dest_ip_bytes[1]}.{dest_ip_bytes[0]}"

    # 3. Destination Port (Bytes 11..12, little-endian)
    info["dest_port"] = data[11] | (data[12] << 8)

    # 4. Module IP Address (Bytes 13..16, little-endian)
    m_ip = data[13:17]
    info["module_ip"] = f"{m_ip[3]}.{m_ip[2]}.{m_ip[1]}.{m_ip[0]}"

    # 5. Module Local Port (Bytes 17..18, little-endian)
    info["local_port"] = data[17] | (data[18] << 8)

    # 6. Gateway IP Address (Bytes 19..22, little-endian)
    gw_ip_bytes = data[19:23]
    info["gateway"] = f"{gw_ip_bytes[3]}.{gw_ip_bytes[2]}.{gw_ip_bytes[1]}.{gw_ip_bytes[0]}"


    # 7. Serial Format / Framing (Byte 27 Bitmask)
    uart_byte = data[27]
    data_bits = (uart_byte & 0x03) + 5
    stop_bits = 2 if ((uart_byte >> 2) & 0x01) else 1
    parity_val = (uart_byte >> 3) & 0x07
    
    parity_map = {0: "NONE", 1: "ODD", 3: "EVEN", 5: "MARK", 7: "SPACE"}
    parity_str = parity_map.get(parity_val, f"Code {parity_val}")
    info["serial_format"] = f"{parity_str}/{data_bits}/{stop_bits}"

    # 8. Baud Rate (Bytes 24..26, 3-byte 24-bit little-endian int)
    baud_val = data[24] | (data[25] << 8) | (data[26] << 16)
    info["baud_rate"] = baud_val if baud_val > 0 else 9600


    # 9. Operating / Work Mode (Byte 23: 0x03=TCP Server, 0x01=TCP Client, 0x02=UDP Server, 0x00=UDP Client)
    mode_code = data[23]
    mode_map = {3: "TCP Server", 1: "TCP Client", 2: "UDP Server", 0: "UDP Client"}
    info["work_mode"] = mode_map.get(mode_code, f"Mode {mode_code}")

    # 10. Subnet Mask (Bytes 31..34, little-endian IPv4: data[34].data[33].data[32].data[31])
    mask_bytes = data[31:35]
    info["subnet_mask"] = f"{mask_bytes[3]}.{mask_bytes[2]}.{mask_bytes[1]}.{mask_bytes[0]}"


    # 11. Firmware / Module Version (Byte 6: high nibble = major, low nibble = minor, e.g. 0x53 = 5.3)
    ver_byte = data[6]
    info["version"] = f"{(ver_byte >> 4) & 0x0F}.{ver_byte & 0x0F}"

    return info



def build_usr_t24_write_packet(dev_info, password_str="110415"):
    """
    Construct exact 40-byte parameter write UDP packet for USR TCP232-T24 matching Wireshark capture:
    - Bytes 00..05 (6 B) : MAC Address
    - Bytes 06..11 (6 B) : Password (ASCII "110415")
    - Bytes 12..39 (28 B): Parameter Payload (raw_data[7..34], omitting Version byte 6)
    Total = 40 bytes.
    """
    payload = bytearray(dev_info.get("raw_data", b"\x00" * 35))
    if len(payload) < 35:
        payload = bytearray(35)

    # 1. MAC Address (Bytes 0..5)
    mac_str = dev_info.get("mac", "")
    if mac_str:
        mac_hex = bytes.fromhex(mac_str.replace(":", "").replace("-", ""))
        payload[0:6] = mac_hex

    # 2. Destination IP (Bytes 7..10, little-endian)
    tip_parts = [int(x) for x in dev_info.get("dest_ip", "192.168.1.250").split(".")]
    payload[7:11] = bytes(reversed(tip_parts))

    # 3. Destination Port (Bytes 11..12, little-endian)
    dp = int(dev_info.get("dest_port", 8234))
    payload[11] = dp & 0xFF
    payload[12] = (dp >> 8) & 0xFF

    # 4. Module IP (Bytes 13..16, little-endian)
    mip_parts = [int(x) for x in dev_info.get("module_ip", "192.168.1.200").split(".")]
    payload[13:17] = bytes(reversed(mip_parts))

    # 5. Local Port (Bytes 17..18, little-endian)
    lp = int(dev_info.get("local_port", 8899))
    payload[17] = lp & 0xFF
    payload[18] = (lp >> 8) & 0xFF

    # 6. Gateway IP (Bytes 19..22, little-endian)
    gw_parts = [int(x) for x in dev_info.get("gateway", "192.168.1.1").split(".")]
    payload[19:23] = bytes(reversed(gw_parts))


    # 7. Work Mode (Byte 23: 0x03=TCP Server, 0x01=TCP Client, 0x02=UDP Server, 0x00=UDP Client)
    mode_str = dev_info.get("work_mode", "TCP Server")
    mode_map = {"TCP Server": 3, "TCP Client": 1, "UDP Server": 2, "UDP Client": 0}
    payload[23] = mode_map.get(mode_str, 3)

    # 8. Baud Rate (Bytes 24..26, 3-byte 24-bit little-endian int)
    baud = int(dev_info.get("baud_rate", 9600))
    payload[24] = baud & 0xFF
    payload[25] = (baud >> 8) & 0xFF
    payload[26] = (baud >> 16) & 0xFF


    # 9. Serial Format (Byte 27 Bitmask)
    fmt = dev_info.get("serial_format", "NONE/8/1")
    parts = fmt.split("/")
    par_name = parts[0].upper() if len(parts) > 0 else "NONE"
    d_bits = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 8
    s_bits = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 1

    rev_par_map = {"NONE": 0, "ODD": 1, "EVEN": 3, "MARK": 5, "SPACE": 7}
    p_val = rev_par_map.get(par_name, 0)
    data_val = (d_bits - 5) & 0x03
    stop_val = 1 if s_bits == 2 else 0
    payload[27] = data_val | (stop_val << 2) | (p_val << 3)

    # 10. Subnet Mask (Bytes 31..34, little-endian IPv4)
    mask_parts = [int(x) for x in dev_info.get("subnet_mask", "255.255.255.0").split(".")]
    if len(mask_parts) >= 4:
        payload[31:35] = bytes(reversed(mask_parts))



    # Construct 40-byte Packet: MAC (6 B) + Password (6 B) + Params (28 B: payload[7..34])
    pwd_bytes = password_str.encode("utf-8")[:6].ljust(6, b"\x00")
    packet = payload[0:6] + pwd_bytes + payload[7:35]

    return bytes(packet[:40].ljust(40, b"\x00"))

def write_usr_config(local_ip, device_info, password_str="110415"):
    """Transmit write command packet over UDP port 1500 to target device."""
    target_ip = device_info.get("module_ip", "255.255.255.255")
    subnet_bc = get_broadcast_address(local_ip)
    targets = [target_ip, "255.255.255.255", subnet_bc]

    packet = build_usr_t24_write_packet(device_info, password_str=password_str)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(2.0)
    try:
        sock.bind(("0.0.0.0", 1500))
    except Exception:
        sock.bind(("0.0.0.0", 0))

    acknowledged = False
    try:
        for ip in targets:
            try:
                sock.sendto(packet, (ip, 1500))
            except Exception:
                pass
        
        try:
            data, addr = sock.recvfrom(1024)
            if addr[0] != local_ip and addr[0] != "127.0.0.1":
                acknowledged = True
        except socket.timeout:
            pass
    finally:
        sock.close()
    return acknowledged




def device_sort_key(dev):
    """Sort key helper: sorts devices numerically by IPv4 address, then by MAC address."""
    ip_str = dev.get("module_ip", "0.0.0.0")
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
    except Exception:
        ip_obj = ipaddress.IPv4Address("0.0.0.0")
    mac_str = dev.get("mac", "").upper()
    return (ip_obj, mac_str)


def discover_usr(local_ip=None, return_list=False):
    if not local_ip:
        local_ip = autodetect_local_ip()
    subnet_bc = get_broadcast_address(local_ip)

    targets = ["255.255.255.255", subnet_bc]
    payload_t24 = bytes.fromhex("FF 01 01 02") + b"\x00" * 36

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(2.0)
    try:
        sock.bind(("0.0.0.0", 1500))
    except Exception:
        sock.bind(("0.0.0.0", 0))

    for target_ip in targets:
        try: sock.sendto(payload_t24, (target_ip, 1500))
        except Exception: pass

    discovered_macs = set()
    results = []
    try:
        while True:
            data, addr = sock.recvfrom(1024)
            sender_ip = addr[0]
            if sender_ip == local_ip or sender_ip == "127.0.0.1":
                continue
            parsed = parse_usr_t24_response(data)
            if parsed and parsed.get("mac"):
                mac_key = parsed["mac"].upper()
                if mac_key not in discovered_macs:
                    discovered_macs.add(mac_key)
                    results.append(parsed)
    except socket.timeout:
        pass
    finally:
        sock.close()

    results.sort(key=device_sort_key)
    return results if return_list else None


# ---------------------------------------------------------------------------
# Full-Screen Curses Graphical TUI Implementation
# ---------------------------------------------------------------------------

def prompt_input_modal(stdscr, title, default_val):
    """Pop-up modal dialog for editing text/numeric parameter values with interactive cursor navigation."""
    h, w = stdscr.getmaxyx()
    box_h, box_w = 7, min(56, w - 4)
    start_y, start_x = max(0, (h - box_h) // 2), max(0, (w - box_w) // 2)

    win = curses.newwin(box_h, box_w, start_y, start_x)
    win.keypad(True)
    win.box()
    try:
        win.addstr(1, 2, f" Edit {title} ", curses.A_BOLD | curses.color_pair(1))
        win.addstr(3, 2, "Value: ")
        win.addstr(5, 2, " [ENTER] Save  |  [ESC] Cancel  |  [^U] Clear ", curses.color_pair(5))
    except curses.error:
        pass
    win.refresh()

    text = list(str(default_val))
    cursor_pos = len(text)
    curses.curs_set(1)

    input_win = curses.newwin(1, box_w - 12, start_y + 3, start_x + 9)
    input_win.keypad(True)

    while True:
        input_win.erase()
        disp_str = "".join(text)
        try:
            input_win.addstr(0, 0, disp_str[:box_w - 13])
            input_win.move(0, min(cursor_pos, box_w - 13))
        except curses.error:
            pass
        input_win.refresh()

        key = input_win.getch()

        if key in (10, 13):  # Enter key: Confirm
            break
        elif key == 27:      # ESC key: Keep default/cancel
            text = list(str(default_val))
            break
        elif key == 21:      # Ctrl+U: Clear entire input line
            text = []
            cursor_pos = 0
        elif key == 11:      # Ctrl+K: Clear to end of line
            text = text[:cursor_pos]
        elif key in (curses.KEY_LEFT, ord('h')):
            if cursor_pos > 0:
                cursor_pos -= 1
        elif key in (curses.KEY_RIGHT, ord('l')):
            if cursor_pos < len(text):
                cursor_pos += 1
        elif key in (curses.KEY_HOME, 1): # Home (Ctrl+A / Home)
            cursor_pos = 0
        elif key in (curses.KEY_END, 5):  # End (Ctrl+E / End)
            cursor_pos = len(text)
        elif key in (curses.KEY_BACKSPACE, 127, 8): # Backspace
            if cursor_pos > 0:
                text.pop(cursor_pos - 1)
                cursor_pos -= 1
        elif key in (curses.KEY_DC,):  # Delete key
            if cursor_pos < len(text):
                text.pop(cursor_pos)
        elif 32 <= key <= 126:  # Printable ASCII
            if len(text) < box_w - 14:
                text.insert(cursor_pos, chr(key))
                cursor_pos += 1


    curses.curs_set(0)
    res_str = "".join(text).strip()
    return res_str if res_str else str(default_val)


def prompt_picker_modal(stdscr, title, options, default_val=None):
    """Pop-up modal dialog for selecting from a list of options."""
    h, w = stdscr.getmaxyx()
    box_h = len(options) + 4
    box_w = min(46, w - 4)
    start_y, start_x = max(0, (h - box_h) // 2), max(0, (w - box_w) // 2)

    win = curses.newwin(box_h, box_w, start_y, start_x)
    win.keypad(True)
    
    sel = 0
    if default_val and str(default_val) in options:
        sel = options.index(str(default_val))

    while True:
        win.erase()
        win.box()
        win.addstr(1, 2, f" Select {title} ", curses.A_BOLD | curses.color_pair(1))
        for idx, opt in enumerate(options):
            if idx == sel:
                win.addstr(3 + idx, 4, f"> {opt} <", curses.color_pair(2) | curses.A_BOLD)
            else:
                win.addstr(3 + idx, 4, f"  {opt}  ")
        win.refresh()

        key = win.getch()
        if key in [curses.KEY_UP, ord('k')]:
            sel = (sel - 1) % len(options)
        elif key in [curses.KEY_DOWN, ord('j')]:
            sel = (sel + 1) % len(options)
        elif key in [10, 13, ord(' ')]:
            return options[sel]
        elif key in [27, ord('q')]:
            return None


def prompt_password_modal(stdscr, default_pwd="110415"):
    """Pop-up modal dialog for confirming/editing USR write password."""
    h, w = stdscr.getmaxyx()
    box_h, box_w = 9, min(56, w - 4)
    start_y, start_x = max(0, (h - box_h) // 2), max(0, (w - box_w) // 2)

    win = curses.newwin(box_h, box_w, start_y, start_x)
    win.keypad(True)

    use_custom = False
    custom_chars = list(default_pwd)
    cursor_pos = len(custom_chars)

    while True:
        win.erase()
        win.box()
        try:
            win.addstr(1, 2, " Write Authorization Password ", curses.A_BOLD | curses.color_pair(1))
            win.addstr(2, 2, "Only change if password was modified on module.", curses.A_DIM)
            win.addstr(3, 2, "-" * max(0, box_w - 4), curses.A_DIM)

            # Option 0: Default Password
            opt0_str = f" [x] Default Password ({default_pwd})" if not use_custom else f" [ ] Default Password ({default_pwd})"
            attr0 = curses.color_pair(2) | curses.A_BOLD if not use_custom else 0
            win.addstr(4, 3, opt0_str[:box_w - 6], attr0)

            # Option 1: Custom Password
            cust_val = "".join(custom_chars)
            opt1_str = f" [x] Custom Password  : {cust_val}" if use_custom else f" [ ] Custom Password  : [ {cust_val} ]"
            attr1 = curses.color_pair(2) | curses.A_BOLD if use_custom else curses.A_DIM
            win.addstr(5, 3, opt1_str[:box_w - 6], attr1)

            legend_str = "[Up/Dn] Mode | [Type] Custom | [ENTER] Transmit"
            lx = max(1, (box_w - len(legend_str)) // 2)
            win.addstr(7, lx, legend_str[:max(0, box_w - 2)], curses.color_pair(5))
        except curses.error:
            pass

        win.refresh()

        if use_custom:
            curses.curs_set(1)
            try:
                win.move(5, 27 + min(cursor_pos, max(0, box_w - 30)))
            except curses.error:
                pass
        else:
            curses.curs_set(0)

        key = win.getch()

        if key in (10, 13):  # ENTER key
            curses.curs_set(0)
            if not use_custom:
                return default_pwd
            else:
                res = "".join(custom_chars).strip()
                return res if res else default_pwd

        elif key in (27, ord('q'), ord('Q')):  # ESC / Q: Cancel write
            curses.curs_set(0)
            return None

        elif key in (curses.KEY_UP, curses.KEY_DOWN, 9, ord('k'), ord('j')):
            use_custom = not use_custom

        elif use_custom:
            if key in (curses.KEY_LEFT,):
                if cursor_pos > 0: cursor_pos -= 1
            elif key in (curses.KEY_RIGHT,):
                if cursor_pos < len(custom_chars): cursor_pos += 1
            elif key in (curses.KEY_HOME, 1):
                cursor_pos = 0
            elif key in (curses.KEY_END, 5):
                cursor_pos = len(custom_chars)
            elif key in (curses.KEY_BACKSPACE, 127, 8):
                if cursor_pos > 0:
                    custom_chars.pop(cursor_pos - 1)
                    cursor_pos -= 1
            elif key in (curses.KEY_DC,):
                if cursor_pos < len(custom_chars):
                    custom_chars.pop(cursor_pos)
            elif key == 21:  # Ctrl+U: Clear custom password line
                custom_chars = []
                cursor_pos = 0
            elif 32 <= key <= 126:
                if len(custom_chars) < 16:
                    custom_chars.insert(cursor_pos, chr(key))
                    cursor_pos += 1


    curses.curs_set(0)
    return default_pwd



def prompt_serial_format_modal(stdscr, current_fmt="NONE/8/1"):

    """Pop-up modal dialog for editing Serial Framing (Parity, Data Bits, Stop Bits) in a single screen."""
    parts = str(current_fmt).split("/")
    cur_par = parts[0].upper() if len(parts) > 0 else "NONE"
    cur_db = parts[1] if len(parts) > 1 else "8"
    cur_sb = parts[2] if len(parts) > 2 else "1"

    parity_options = ["NONE", "ODD", "EVEN", "MARK", "SPACE"]
    databits_options = ["5", "6", "7", "8"]
    stopbits_options = ["1", "2"]

    par_idx = parity_options.index(cur_par) if cur_par in parity_options else 0
    db_idx = databits_options.index(cur_db) if cur_db in databits_options else 3
    sb_idx = stopbits_options.index(cur_sb) if cur_sb in stopbits_options else 0

    active_row = 0  # 0 = Parity, 1 = Data Bits, 2 = Stop Bits

    h, w = stdscr.getmaxyx()
    box_h, box_w = 9, min(58, w - 4)
    start_y, start_x = max(0, (h - box_h) // 2), max(0, (w - box_w) // 2)

    win = curses.newwin(box_h, box_w, start_y, start_x)
    win.keypad(True)

    while True:
        win.erase()
        win.box()
        try:
            win.addstr(1, 2, " Edit Serial Framing Format ", curses.A_BOLD | curses.color_pair(1))
            
            # Row 0: Parity
            par_str = f" Parity    : < {parity_options[par_idx]:^5} >"
            attr0 = curses.color_pair(2) | curses.A_BOLD if active_row == 0 else 0
            win.addstr(3, 3, par_str[:box_w - 6], attr0)

            # Row 1: Data Bits
            db_str = f" Data Bits : < {databits_options[db_idx]:^5} >"
            attr1 = curses.color_pair(2) | curses.A_BOLD if active_row == 1 else 0
            win.addstr(4, 3, db_str[:box_w - 6], attr1)

            # Row 2: Stop Bits
            sb_str = f" Stop Bits : < {stopbits_options[sb_idx]:^5} >"
            attr2 = curses.color_pair(2) | curses.A_BOLD if active_row == 2 else 0
            win.addstr(5, 3, sb_str[:box_w - 6], attr2)

            legend_str = "[Up/Dn] Field | [Left/Right] Change | [ENTER] Save"
            lx = max(1, (box_w - len(legend_str)) // 2)
            win.addstr(7, lx, legend_str[:max(0, box_w - 2)], curses.color_pair(5))




        except curses.error:
            pass

        win.refresh()
        key = win.getch()

        if key in (10, 13):  # ENTER key: Confirm
            break
        elif key in (27, ord('q'), ord('Q')): # ESC / q: Cancel
            return None
        elif key in (curses.KEY_UP, ord('k')):
            active_row = (active_row - 1) % 3
        elif key in (curses.KEY_DOWN, ord('j'), 9):  # Down / TAB
            active_row = (active_row + 1) % 3
        elif key in (curses.KEY_LEFT, ord('h')):
            if active_row == 0:
                par_idx = (par_idx - 1) % len(parity_options)
            elif active_row == 1:
                db_idx = (db_idx - 1) % len(databits_options)
            elif active_row == 2:
                sb_idx = (sb_idx - 1) % len(stopbits_options)
        elif key in (curses.KEY_RIGHT, ord('l')):
            if active_row == 0:
                par_idx = (par_idx + 1) % len(parity_options)
            elif active_row == 1:
                db_idx = (db_idx + 1) % len(databits_options)
            elif active_row == 2:
                sb_idx = (sb_idx + 1) % len(stopbits_options)

    return f"{parity_options[par_idx]}/{databits_options[db_idx]}/{stopbits_options[sb_idx]}"


def prompt_debug_modal(stdscr, dev_info):

    """Pop-up modal dialog showing raw 35-byte discovery payload hex and byte breakdown for debugging."""
    if not dev_info or "raw_data" not in dev_info:
        return

    raw = dev_info["raw_data"]
    h, w = stdscr.getmaxyx()
    box_h = min(20, max(10, h - 2))
    box_w = min(74, max(40, w - 4))
    start_y = max(0, (h - box_h) // 2)
    start_x = max(0, (w - box_w) // 2)

    win = curses.newwin(box_h, box_w, start_y, start_x)
    win.keypad(True)
    win.box()
    try:
        win.addstr(1, 2, " Raw Packet & Byte Offset Inspector ", curses.A_BOLD | curses.color_pair(1))
        win.addstr(2, 2, f"Hex: {raw.hex()}"[:box_w - 4], curses.A_DIM)
        win.addstr(3, 2, "-" * max(0, box_w - 4), curses.A_DIM)
    except curses.error:
        pass

    mode_map = {3: "TCP Server", 1: "TCP Client", 2: "UDP Server", 0: "UDP Client"}
    mode_str = mode_map.get(raw[23], f"Mode {raw[23]}")

    uart_byte = raw[27]
    d_bits = (uart_byte & 0x03) + 5
    s_bits = 2 if ((uart_byte >> 2) & 0x01) else 1
    p_val = (uart_byte >> 3) & 0x07
    p_map = {0: "NONE", 1: "ODD", 3: "EVEN", 5: "MARK", 7: "SPACE"}
    p_str = p_map.get(p_val, f"Code {p_val}")
    fmt_str = f"{p_str}/{d_bits}/{s_bits}"

    baud_val = raw[24] | (raw[25] << 8) | (raw[26] << 16)

    lines = [
        f" [00..05] MAC Address    : {':'.join(f'{b:02X}' for b in raw[0:6])}",
        f" [06]     Version        : 0x{raw[6]:02X} (v{(raw[6]>>4)&0xF}.{raw[6]&0xF})",
        f" [07..10] Dest IP        : {raw[10]}.{raw[9]}.{raw[8]}.{raw[7]} (Hex: {raw[7:11].hex()})",
        f" [11..12] Dest Port      : {raw[11] | (raw[12]<<8)} (Hex: {raw[11:13].hex()})",
        f" [13..16] Module IP      : {raw[16]}.{raw[15]}.{raw[14]}.{raw[13]} (Hex: {raw[13:17].hex()})",
        f" [17..18] Local Port     : {raw[17] | (raw[18]<<8)} (Hex: {raw[17:19].hex()})",
        f" [19..22] Gateway IP     : {raw[22]}.{raw[21]}.{raw[20]}.{raw[19]} (Hex: {raw[19:23].hex()})",
        f" [23]     Work Mode      : 0x{raw[23]:02X} ({mode_str})",
        f" [24..26] Baud Rate      : {baud_val} (Hex: {raw[24:27].hex()})",
        f" [27]     UART Format    : 0x{raw[27]:02X} ({fmt_str})",
        f" [28]     Byte 28        : 0x{raw[28]:02X} ({raw[28]})",
        f" [29..30] Magic/Chk      : {raw[29:31].hex()}",
        f" [31..34] Subnet Mask    : {raw[34]}.{raw[33]}.{raw[32]}.{raw[31]} (Hex: {raw[31:35].hex()})"
    ]



    top_idx = 0
    max_visible = max(1, box_h - 5)

    while True:
        for i in range(max_visible):
            l_idx = top_idx + i
            row_y = 4 + i
            if l_idx < len(lines) and row_y < box_h - 1:
                try:
                    win.addstr(row_y, 2, f"{lines[l_idx]:<{box_w - 4}}"[:box_w - 4])
                except curses.error:
                    pass

        try:
            win.addstr(box_h - 1, 2, " [UP/DN] Scroll  [ESC/ENTER/D] Close ", curses.color_pair(5))
        except curses.error:
            pass

        win.refresh()
        key = win.getch()

        if key in (27, 10, 13, ord('q'), ord('Q'), ord('d'), ord('D')):
            break
        elif key in (curses.KEY_UP, ord('k')):
            if top_idx > 0:
                top_idx -= 1
        elif key in (curses.KEY_DOWN, ord('j')):
            if top_idx + max_visible < len(lines):
                top_idx += 1


def curses_tui_main(stdscr, local_ip=None):
    """Main Curses Graphical TUI Application Loop."""
    if not local_ip:
        local_ip = autodetect_local_ip()
    curses.curs_set(0)

    curses.use_default_colors()
    curses.init_pair(1, curses.COLOR_WHITE, curses.COLOR_BLUE)  # Header & Footer bars (White on Blue)
    curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_WHITE) # Selection highlight bar (Black on White)
    curses.init_pair(3, curses.COLOR_GREEN, -1)                 # Active / Success status (Green)
    curses.init_pair(4, curses.COLOR_RED, -1)                   # Alerts / Warnings (Red)
    curses.init_pair(5, curses.COLOR_YELLOW, -1)                # High-visibility Key legends (Yellow/Gold)




    stdscr.keypad(True)
    stdscr.timeout(100)

    devices = []
    selected_dev_idx = 0
    selected_field_idx = 0
    active_pane = 0  # 0 = Devices pane (left), 1 = Form pane (right)
    edited_params = None
    current_password = "110415"

    # Perform initial automatic LAN scan on startup
    discovered = discover_usr(local_ip, return_list=True)
    if discovered:
        devices = discovered
        selected_dev_idx = 0
        edited_params = copy.deepcopy(devices[0])
        status_msg = f"Discovered {len(devices)} device(s). Selected {edited_params.get('module_ip')}."
    else:
        status_msg = "Scan complete. No USR devices found on LAN. Press [S] to re-scan."

    field_keys = [
        "module_ip", "subnet_mask", "gateway", "local_port", "work_mode",
        "dest_ip", "dest_port", "baud_rate", "serial_format"
    ]
    field_labels = [
        "Module IP", "Subnet Mask", "Gateway IP", "Local Port", "Work Mode",
        "Destination IP", "Destination Port", "Baud Rate", "Serial Format"
    ]


    while True:
        h, w = stdscr.getmaxyx()
        stdscr.erase()

        # Header Title
        try:
            if w >= 85:
                title_str = f" USR TCP232-T24 Config Utility | (c) Jonathan Hunter 2026 | Local: {local_ip} "
            elif w >= 65:
                title_str = f" USR T24 Config | (c) Jonathan Hunter 2026 | Local: {local_ip} "
            else:
                title_str = f" USR T24 Config | (c) Jonathan Hunter 2026 "
            stdscr.addstr(0, 0, title_str.center(w - 1, "="), curses.color_pair(1) | curses.A_BOLD)
        except curses.error:
            pass




        left_w = max(26, min(32, w // 3)) if w >= 60 else max(20, w // 3)
        right_w = max(10, w - left_w - 1)
        win_h = max(5, h - 4)

        # 1. Main Background & Header/Footer
        stdscr.noutrefresh()

        # 2. Left Window: Discovered Devices
        dev_win = curses.newwin(win_h, left_w, 1, 0)
        dev_win.box()
        dev_win.addstr(0, 2, " Discovered Devices ", curses.A_BOLD | (curses.color_pair(5) if active_pane == 0 else 0))

        if not devices:
            dev_win.addstr(2, 2, "No devices.", curses.A_DIM)
            dev_win.addstr(3, 2, "Press [S] Scan", curses.color_pair(5))
        else:
            for idx, dev in enumerate(devices):
                ip_str = str(dev.get('module_ip') or 'Unknown')
                mac_str = str(dev.get('mac') or '')
                short_mac = mac_str[-8:] if len(mac_str) >= 8 else mac_str
                disp_str = f"{ip_str:<14} ({short_mac})" if left_w >= 30 else ip_str
                if idx == selected_dev_idx:
                    attr = curses.color_pair(2) | curses.A_BOLD if active_pane == 0 else curses.A_REVERSE
                    dev_win.addstr(2 + idx, 2, disp_str[:left_w - 4], attr)
                else:
                    dev_win.addstr(2 + idx, 2, disp_str[:left_w - 4])
        dev_win.noutrefresh()

        # 3. Right Window: Device Form Fields
        form_win = curses.newwin(win_h, right_w, 1, left_w + 1)
        form_win.box()
        form_win.addstr(0, 2, " Device Configuration ", curses.A_BOLD | (curses.color_pair(5) if active_pane == 1 else 0))

        if edited_params:
            # Read-Only Metadata Header
            mac_str = str(edited_params.get("mac", "N/A"))
            ver_str = str(edited_params.get("version", "5.3"))
            pwd_tag = "(Default)" if current_password == "110415" else "(Custom)"
            
            form_win.addstr(1, 2, f" MAC Address     : {mac_str}"[:right_w - 4], curses.A_DIM)
            form_win.addstr(2, 2, f" Version / Pwd   : v{ver_str} | Pwd: {current_password} {pwd_tag}"[:right_w - 4], curses.A_DIM)
            try:
                form_win.addstr(3, 2, "-" * max(0, right_w - 4), curses.A_DIM)
            except curses.error:
                pass


            is_tcp_server = (edited_params.get("work_mode") == "TCP Server")

            # Editable Form Fields
            for f_idx, (fk, flabel) in enumerate(zip(field_keys, field_labels)):
                val_str = str(edited_params.get(fk, ""))
                is_disabled = is_tcp_server and (fk in ["dest_ip", "dest_port"])
                dis_tag = " [N/A in TCP Server]" if is_disabled else ""

                if f_idx == selected_field_idx and active_pane == 1:
                    row_str = f" {flabel:<16}: {val_str}{dis_tag}"
                    attr = curses.color_pair(2) | curses.A_BOLD
                elif is_disabled:
                    row_str = f" {flabel:<16}: {val_str}{dis_tag}"
                    attr = curses.A_DIM
                else:
                    row_str = f" {flabel:<16}: {val_str}"
                    attr = 0

                row_y = 4 + f_idx
                if row_y < win_h - 1:
                    form_win.addstr(row_y, 2, row_str[:right_w - 4], attr)

        else:
            form_win.addstr(2, 2, "No device selected. Press [S] to Scan.", curses.A_DIM)

        # 4. Status Bar & Bottom Legend Bar
        try:
            stdscr.addstr(h - 3, 2, f"Status: {status_msg}"[:max(0, w - 4)], curses.color_pair(3))
        except curses.error:
            pass

        try:
            legend = " [S] Scan  |  [TAB/Arrows] Move  |  [ENTER/E] Edit  |  [D] Debug  |  [P] Password  |  [W] Write  |  [Q] Quit "
            bar_text = legend.center(w - 1, " ") if w > 1 else ""
            stdscr.addstr(h - 1, 0, bar_text[:max(0, w - 1)], curses.color_pair(1) | curses.A_BOLD)
        except curses.error:
            pass


        stdscr.noutrefresh()
        dev_win.noutrefresh()
        form_win.noutrefresh()

        # Synchronize screen buffers
        curses.doupdate()



        key = stdscr.getch()
        if key in [ord('q'), ord('Q')]:
            break

        elif key in [ord('d'), ord('D')]:
            if devices and selected_dev_idx < len(devices):
                prompt_debug_modal(stdscr, devices[selected_dev_idx])
            elif edited_params:
                prompt_debug_modal(stdscr, edited_params)
            else:
                status_msg = "Error: Please scan and select a device to inspect raw debug bytes."

        elif key in [ord('s'), ord('S')]:

            status_msg = "Scanning LAN for USR modules..."
            stdscr.refresh()
            discovered = discover_usr(local_ip, return_list=True)
            if discovered:
                devices = discovered
                selected_dev_idx = 0
                edited_params = copy.deepcopy(devices[0])
                status_msg = f"Found {len(devices)} device(s). Selected {edited_params.get('module_ip')}."
            else:
                devices = []
                selected_dev_idx = 0
                edited_params = None
                status_msg = "Scan complete. No USR devices found on LAN."


        elif key == 9: # TAB key toggles pane
            active_pane = 1 if active_pane == 0 else 0

        elif key in [curses.KEY_UP, ord('k')]:
            if active_pane == 0 and devices:
                selected_dev_idx = (selected_dev_idx - 1) % len(devices)
                edited_params = copy.deepcopy(devices[selected_dev_idx])
            elif active_pane == 1:
                selected_field_idx = (selected_field_idx - 1) % len(field_keys)

        elif key in [curses.KEY_DOWN, ord('j')]:
            if active_pane == 0 and devices:
                selected_dev_idx = (selected_dev_idx + 1) % len(devices)
                edited_params = copy.deepcopy(devices[selected_dev_idx])
            elif active_pane == 1:
                selected_field_idx = (selected_field_idx + 1) % len(field_keys)

        elif key in [curses.KEY_LEFT, curses.KEY_RIGHT]:
            active_pane = 1 if active_pane == 0 else 0

        elif key in [10, 13, ord('e'), ord('E')]:
            if not edited_params:
                status_msg = "Error: Please scan and select a device first."
                continue

            active_pane = 1
            cur_key = field_keys[selected_field_idx]
            cur_label = field_labels[selected_field_idx]
            cur_val = edited_params.get(cur_key, "")

            is_tcp_server = (edited_params.get("work_mode") == "TCP Server")
            if is_tcp_server and (cur_key in ["dest_ip", "dest_port"]):
                status_msg = f"{cur_label} is read-only in TCP Server mode."
                continue


            if cur_key == "work_mode":
                new_val = prompt_picker_modal(stdscr, "Work Mode", ["TCP Server", "TCP Client", "UDP Server", "UDP Client"], default_val=cur_val)
                if new_val:
                    edited_params[cur_key] = new_val
                    status_msg = f"Updated Work Mode to: {new_val}"

            elif cur_key == "baud_rate":
                baud_options = ["300", "600", "1200", "2400", "4800", "9600", "14400", "19200", "38400", "57600", "115200", "230400", "460800", "790000", "Custom..."]
                chosen = prompt_picker_modal(stdscr, "Baud Rate", baud_options, default_val=str(cur_val))
                if chosen:
                    if chosen == "Custom...":
                        new_val = prompt_input_modal(stdscr, "Custom Baud Rate", cur_val)
                    else:
                        new_val = chosen
                    if new_val and new_val.isdigit():
                        edited_params[cur_key] = int(new_val)
                        status_msg = f"Updated Baud Rate to: {new_val} bps"

            elif cur_key == "serial_format":
                new_fmt = prompt_serial_format_modal(stdscr, cur_val)
                if new_fmt:
                    edited_params[cur_key] = new_fmt
                    status_msg = f"Updated Serial Format to: {new_fmt}"




            else:
                new_val = prompt_input_modal(stdscr, cur_label, cur_val)
                if new_val != str(cur_val):
                    edited_params[cur_key] = new_val
                    status_msg = f"Updated {cur_label} to: {new_val}"

        elif key in [ord('p'), ord('P')]:
            new_pwd = prompt_password_modal(stdscr, current_password)
            if new_pwd:
                current_password = new_pwd
                status_msg = f"Write password set to: '{current_password}'"

        elif key in [ord('w'), ord('W')]:
            if not edited_params:
                status_msg = "Error: No device selected to write configuration."
                continue

            status_msg = f"Transmitting write packet to {edited_params.get('module_ip')}..."
            stdscr.refresh()

            success = write_usr_config(local_ip, edited_params, password_str=current_password)
            if success:
                status_msg = f"SUCCESS: Configuration written to {edited_params.get('module_ip')}!"
            else:
                status_msg = f"Write command sent to {edited_params.get('module_ip')}. Device rebooting."



def read_single_device(target_ip, local_ip=None):
    """Query a specific module IP over UDP port 1500 and return its decoded configuration dict."""
    if not local_ip:
        local_ip = autodetect_local_ip()
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(2.0)
    try:
        sock.bind(("0.0.0.0", 1500))
    except Exception:
        sock.bind(("0.0.0.0", 0))

    payload_t24 = bytes.fromhex("FF 01 01 02") + b"\x00" * 36
    try:
        sock.sendto(payload_t24, (target_ip, 1500))
        data, addr = sock.recvfrom(1024)
        if data and len(data) >= 35:
            return parse_usr_t24_response(data)
    except Exception:
        pass
    finally:
        sock.close()
    return None


def is_mac_address(val_str):
    """Check if string is a valid MAC address in hex format."""
    if not val_str:
        return False
    clean = str(val_str).replace(":", "").replace("-", "").replace(".", "").strip()
    return len(clean) == 12 and all(c in "0123456789abcdefABCDEF" for c in clean)


def resolve_target_device(target_arg, local_ip=None):
    """
    Resolve target device configuration dict by IP, MAC address, or LAN discovery.
    - If target_arg is True (target omitted), scans LAN and picks the first discovered module.
    - If target_arg is an IPv4 address, queries the device directly.
    - If target_arg is a MAC address, scans LAN to discover the device with that MAC.
    """
    if not target_arg:
        return None

    if target_arg is True:
        results = discover_usr(local_ip, return_list=True)
        if results and len(results) > 0:
            return results[0]
        return None

    target_str = str(target_arg).strip()

    if is_valid_ipv4(target_str):
        # Query target IP directly
        return read_single_device(target_str, local_ip)
    
    if is_mac_address(target_str):
        # Clean target MAC
        target_mac = normalize_mac_address(target_str)
        # Scan LAN for matching MAC address
        results = discover_usr(local_ip, return_list=True)
        if results:
            for dev in results:
                if dev.get("mac", "").upper() == target_mac.upper():
                    return dev
    return None



def normalize_mac_address(mac_raw):
    """Clean MAC address string to standard format (e.g., D8:B0:4C:11:22:33)."""
    if not mac_raw:
        return ""
    clean = mac_raw.replace(":", "").replace("-", "").replace(".", "").strip()
    if len(clean) == 12:
        return ":".join(clean[i:i+2].upper() for i in range(0, 12, 2))
    return mac_raw


def normalize_work_mode(mode_in):
    """Normalize user work mode CLI strings to official protocol strings."""
    if not mode_in:
        return "TCP Server"
    m = mode_in.lower().replace("-", "").replace("_", "").replace(" ", "")
    if "client" in m and "udp" in m: return "UDP Client"
    if "server" in m and "udp" in m: return "UDP Server"
    if "client" in m: return "TCP Client"
    if "server" in m: return "TCP Server"
    return mode_in


def print_device_readout(dev_info):
    """Print clean text configuration readout and generate CLI write command string for cloning."""
    print("[*] USR TCP232-T24 Config Utility | (c) Jonathan Hunter 2026")
    print("=" * 68)
    print(f" USR TCP232-T24 Configuration Dump (Module IP: {dev_info.get('module_ip')})")
    print("=" * 68)
    print(f" MAC Address     : {dev_info.get('mac')}")
    print(f" Module Version  : v{dev_info.get('version')}")
    print(f" Module IP       : {dev_info.get('module_ip')}")
    print(f" Subnet Mask     : {dev_info.get('subnet_mask')}")
    print(f" Gateway IP      : {dev_info.get('gateway')}")
    print(f" Local Port      : {dev_info.get('local_port')}")
    print(f" Work Mode       : {dev_info.get('work_mode')}")
    print(f" Destination IP  : {dev_info.get('dest_ip')}")
    print(f" Destination Port: {dev_info.get('dest_port')}")
    print(f" Baud Rate       : {dev_info.get('baud_rate')} bps")
    print(f" Serial Format   : {dev_info.get('serial_format')}")
    print("=" * 68)
    print("\n[*] To program / clone these parameters into a target module, run:")
    cmd = (
        f"./usr24.py --write {dev_info.get('mac')} "
        f"--ip {dev_info.get('module_ip')} "
        f"--subnet {dev_info.get('subnet_mask')} "
        f"--gateway {dev_info.get('gateway')} "
        f"--local-port {dev_info.get('local_port')} "
        f"--mode \"{dev_info.get('work_mode')}\" "
        f"--dest-ip {dev_info.get('dest_ip')} "
        f"--dest-port {dev_info.get('dest_port')} "
        f"--baud {dev_info.get('baud_rate')} "
        f"--serial {dev_info.get('serial_format')}"
    )
    print(f"\n{cmd}\n")


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(
        prog="usr24.py",
        description="USR TCP232-T24 (Firmware v5.3) UDP Configuration Utility | (c) Jonathan Hunter 2026",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Interactive Full-Screen TUI Mode:
    ./usr24.py
    ./usr24.py 192.168.1.100

  Scan LAN for USR Modules:
    ./usr24.py -s
    ./usr24.py --scan 192.168.1.100

  Read / Dump Module Configuration by IP or MAC:
    ./usr24.py --read 192.168.1.200
    ./usr24.py --read D8:B0:4C:11:22:33 --json

  Write Parameters directly or from JSON file / stdin (-):
    ./usr24.py --write 192.168.1.200 --ip 192.168.1.201 --subnet 255.255.255.0
    ./usr24.py --write D8:B0:4C:11:22:33 --baud 790000 --serial ODD/8/1
    ./usr24.py --write D8:B0:4C:11:22:33 --json config.json
    ./usr24.py --read 192.168.1.200 --json | ./usr24.py --write D8:B0:4C:11:22:33 --json --ip 192.168.1.201
"""
    )

    parser.add_argument("host_ip", nargs="?", default=None, help="Local host LAN IP address (autodetected if omitted)")
    parser.add_argument("-s", "--scan", action="store_true", help="Scan LAN for USR modules and print results")
    parser.add_argument("-r", "--read", metavar="TARGET", nargs="?", const=True, default=False, help="Read & dump configuration of target IP or MAC address (autodetects if omitted)")

    parser.add_argument("-w", "--write", metavar="TARGET", nargs="?", const=True, default=False, help="Execute write operation to target IP or MAC address")
    parser.add_argument("--json", nargs="?", const="-", default=None, metavar="FILE", help="JSON format for --read output, or JSON input file/stdin ('-' for stdin) for --write")
    
    # Parameter Override Options for Write Command Line Mode
    parser.add_argument("--mac", help="Target module MAC address (e.g., D8:B0:4C:11:22:33)")
    parser.add_argument("--ip", help="Set Module IP Address (e.g., 192.168.1.200)")
    parser.add_argument("--subnet", help="Set Subnet Mask (e.g., 255.255.255.0)")
    parser.add_argument("--gateway", help="Set Default Gateway IP (e.g., 192.168.1.1)")
    parser.add_argument("--local-port", type=int, help="Set Module Local Port (e.g., 8899)")
    parser.add_argument("--mode", help="Set Work Mode ('TCP Server', 'TCP Client', 'UDP Server', 'UDP Client')")
    parser.add_argument("--dest-ip", help="Set Destination IP (e.g., 192.168.1.250)")
    parser.add_argument("--dest-port", type=int, help="Set Destination Port (e.g., 8234)")
    parser.add_argument("--baud", type=int, help="Set Serial Baud Rate (e.g., 9600, 115200, 790000)")
    parser.add_argument("--serial", help="Set Serial Format Framing (e.g., NONE/8/1, ODD/7/2)")
    parser.add_argument("--password", default="110415", help="USR Security Write Password (default: 110415)")

    args = parser.parse_args()

    local_ip_arg = args.host_ip if (args.host_ip and not args.host_ip.startswith("-")) else autodetect_local_ip()

    if args.read and not args.write:
        # Non-interactive Read Mode (accepts IP or MAC)
        dev_info = resolve_target_device(args.read, local_ip_arg)
        if dev_info:
            if args.json is not None:
                json_data = {k: v for k, v in dev_info.items() if k != "raw_data"}
                print(json.dumps(json_data, indent=2))
            else:
                print_device_readout(dev_info)
        else:
            print(f"[-] Error: Could not find or read USR module at target '{args.read}'")
            sys.exit(1)

    elif args.write or args.mac or args.ip or args.subnet or args.gateway or args.baud or args.serial or args.mode or (args.json and args.json != "-"):
        # Non-interactive Command Line Write Mode
        target_spec = args.write if isinstance(args.write, str) else (args.mac or args.read)
        dev_info = {}

        if args.json:
            json_target = args.json
            try:
                if json_target == "-" or not sys.stdin.isatty():
                    dev_info = json.load(sys.stdin)
                else:
                    with open(json_target, "r") as f:
                        dev_info = json.load(f)
            except Exception as e:
                print(f"[-] Error parsing JSON input ('{json_target}'): {e}")
                sys.exit(1)
        elif target_spec:
            # Resolve target existing settings via IP or MAC
            resolved = resolve_target_device(target_spec, local_ip_arg)
            if resolved:
                dev_info = resolved

        # Apply CLI overrides
        mac_arg = args.mac if args.mac else (target_spec if is_mac_address(target_spec) else None)
        if mac_arg:
            dev_info["mac"] = normalize_mac_address(mac_arg)
            mac_hex = dev_info["mac"].replace(":", "")
            if len(mac_hex) == 12:
                mac_bytes = bytes.fromhex(mac_hex)
                if "raw_data" not in dev_info or len(dev_info.get("raw_data", b"")) < 35:
                    base_raw = bytearray(35)
                    base_raw[0:6] = mac_bytes
                    base_raw[6] = 0x53  # v5.3
                    base_raw[29:31] = b"\x01\x84"
                    dev_info["raw_data"] = bytes(base_raw)
                else:
                    raw = bytearray(dev_info["raw_data"])
                    raw[0:6] = mac_bytes
                    dev_info["raw_data"] = bytes(raw)

        if args.ip: dev_info["module_ip"] = args.ip
        if args.subnet: dev_info["subnet_mask"] = args.subnet
        if args.gateway: dev_info["gateway"] = args.gateway
        if args.local_port: dev_info["local_port"] = args.local_port
        if args.mode: dev_info["work_mode"] = normalize_work_mode(args.mode)
        if args.dest_ip: dev_info["dest_ip"] = args.dest_ip
        if args.dest_port: dev_info["dest_port"] = args.dest_port
        if args.baud: dev_info["baud_rate"] = args.baud
        if args.serial: dev_info["serial_format"] = args.serial

        if "mac" not in dev_info or not dev_info["mac"]:
            print("[-] Error: Target MAC address is required for write operation. Specify --write <MAC_OR_IP> or --mac <MAC_ADDRESS>")
            sys.exit(1)

        print("[*] USR TCP232-T24 Config Utility | (c) Jonathan Hunter 2026")
        target_desc = dev_info.get("module_ip") or dev_info.get("mac")
        print(f"[*] Transmitting 40-byte write packet to target {target_desc} (MAC: {dev_info['mac']})...")
        
        success = write_usr_config(local_ip_arg, dev_info, password_str=args.password)
        if success:
            print("[+] SUCCESS: Configuration packet transmitted! Target device is updating/rebooting.")
        else:
            print("[+] Configuration write command sent. Device rebooting.")



    elif args.scan:
        # Non-interactive quick scan
        print("[*] USR TCP232-T24 Config Utility | (c) Jonathan Hunter 2026")
        results = discover_usr(local_ip_arg, return_list=True)
        if results:
            for dev in results:
                print(f"[+] Device IP: {dev.get('module_ip'):<15} MAC: {dev.get('mac'):<18} Ver: v{dev.get('version'):<5} Format: {dev.get('serial_format')}")
        else:
            print("[-] No USR devices found.")

    else:
        # Default: Full-Screen Graphical Curses TUI
        try:
            curses.wrapper(lambda stdscr: curses_tui_main(stdscr, local_ip_arg))
        except KeyboardInterrupt:
            pass


