"""
Main Curses Application Loop & Interface Manager
"""

import copy
import curses
from typing import List, Optional

from .components import init_curses_colors
from .modals import (
    prompt_input_modal,
    prompt_picker_modal,
    prompt_password_modal,
    prompt_serial_format_modal,
    prompt_debug_modal,
)
from ..models import DeviceConfig, SerialFraming, WorkMode
from ..network import discover_usr, write_usr_config, autodetect_local_ip, resolve_network_target


def curses_tui_main(stdscr, local_ip: Optional[str] = None, interface: Optional[str] = None):
    """Main Curses Graphical TUI Application Loop."""
    local_ip, interface = resolve_network_target(local_ip, interface)

    curses.curs_set(0)
    init_curses_colors()
    stdscr.keypad(True)
    stdscr.timeout(100)

    devices: List[DeviceConfig] = []
    selected_dev_idx = 0
    selected_field_idx = 0
    active_pane = 0  # 0 = Devices pane (left), 1 = Form pane (right)
    edited_params: Optional[DeviceConfig] = None
    current_password = "110415"

    # Initial scan on startup
    discovered = discover_usr(local_ip=local_ip, interface=interface)
    if discovered:
        devices = discovered
        selected_dev_idx = 0
        edited_params = copy.deepcopy(devices[0])
        status_msg = f"Discovered {len(devices)} device(s). Selected {edited_params.module_ip}."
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

        # Header Title Bar
        try:
            net_info = f"{interface} ({local_ip or 'no IP'})" if interface else (local_ip or "Auto")
            if w >= 85:
                title_str = f" USR TCP232-T24 Config Utility | (c) Jonathan Hunter 2026 | Net: {net_info} "
            elif w >= 65:
                title_str = f" USR T24 Config | (c) Jonathan Hunter 2026 | Net: {net_info} "
            else:
                title_str = f" USR T24 Config | (c) Jonathan Hunter 2026 "
            stdscr.addstr(0, 0, title_str.center(w - 1, "="), curses.color_pair(1) | curses.A_BOLD)
        except curses.error:
            pass


        left_w = max(26, min(32, w // 3)) if w >= 60 else max(20, w // 3)
        right_w = max(10, w - left_w - 1)
        win_h = max(5, h - 4)

        stdscr.noutrefresh()

        # Left Pane: Discovered Devices
        dev_win = curses.newwin(win_h, left_w, 1, 0)
        dev_win.box()
        dev_win.addstr(0, 2, " Discovered Devices ", curses.A_BOLD | (curses.color_pair(5) if active_pane == 0 else 0))

        if not devices:
            dev_win.addstr(2, 2, "No devices.", curses.A_DIM)
            dev_win.addstr(3, 2, "Press [S] Scan", curses.color_pair(5))
        else:
            for idx, dev in enumerate(devices):
                ip_str = dev.module_ip or "Unknown"
                short_mac = dev.mac[-8:] if len(dev.mac) >= 8 else dev.mac
                disp_str = f"{ip_str:<14} ({short_mac})" if left_w >= 30 else ip_str
                if idx == selected_dev_idx:
                    attr = curses.color_pair(2) | curses.A_BOLD if active_pane == 0 else curses.A_REVERSE
                    dev_win.addstr(2 + idx, 2, disp_str[:left_w - 4], attr)
                else:
                    dev_win.addstr(2 + idx, 2, disp_str[:left_w - 4])
        dev_win.noutrefresh()

        # Right Pane: Device Form Fields
        form_win = curses.newwin(win_h, right_w, 1, left_w + 1)
        form_win.box()
        form_win.addstr(0, 2, " Device Configuration ", curses.A_BOLD | (curses.color_pair(5) if active_pane == 1 else 0))

        if edited_params:
            pwd_tag = "(Default)" if current_password == "110415" else "(Custom)"
            form_win.addstr(1, 2, f" MAC Address     : {edited_params.mac}"[:right_w - 4], curses.A_DIM)
            form_win.addstr(2, 2, f" Version / Pwd   : v{edited_params.version} | Pwd: {current_password} {pwd_tag}"[:right_w - 4], curses.A_DIM)
            try:
                form_win.addstr(3, 2, "-" * max(0, right_w - 4), curses.A_DIM)
            except curses.error:
                pass

            is_tcp_server = (edited_params.work_mode == WorkMode.TCP_SERVER)

            for f_idx, (fk, flabel) in enumerate(zip(field_keys, field_labels)):
                if fk == "work_mode":
                    val_str = edited_params.work_mode.to_display_string()
                elif fk == "serial_format":
                    val_str = str(edited_params.serial_format)
                else:
                    val_str = str(getattr(edited_params, fk, ""))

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

        # Status Bar & Bottom Legend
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
        curses.doupdate()



        # User Input Handling

        try:
            key = stdscr.getch()
        except KeyboardInterrupt:
            break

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
            discovered = discover_usr(local_ip=local_ip, interface=interface)
            if discovered:
                devices = discovered
                selected_dev_idx = 0
                edited_params = copy.deepcopy(devices[0])
                status_msg = f"Found {len(devices)} device(s). Selected {edited_params.module_ip}."
            else:
                devices = []
                selected_dev_idx = 0
                edited_params = None
                status_msg = "Scan complete. No USR devices found on LAN."

        elif key == 9:  # TAB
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
            cur_val = str(getattr(edited_params, cur_key, ""))

            is_tcp_server = (edited_params.work_mode == WorkMode.TCP_SERVER)
            if is_tcp_server and (cur_key in ["dest_ip", "dest_port"]):
                status_msg = f"{cur_label} is read-only in TCP Server mode."
                continue

            if cur_key == "work_mode":
                options = ["TCP Server", "TCP Client", "UDP Server", "UDP Client"]
                new_val = prompt_picker_modal(stdscr, "Work Mode", options, default_val=edited_params.work_mode.to_display_string())
                if new_val:
                    edited_params.work_mode = WorkMode.from_str(new_val)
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
                        edited_params.baud_rate = int(new_val)
                        status_msg = f"Updated Baud Rate to: {new_val} bps"

            elif cur_key == "serial_format":
                new_fmt = prompt_serial_format_modal(stdscr, str(edited_params.serial_format))
                if new_fmt:
                    edited_params.serial_format = SerialFraming.from_str(new_fmt)
                    status_msg = f"Updated Serial Format to: {new_fmt}"

            else:
                new_val = prompt_input_modal(stdscr, cur_label, cur_val)
                if new_val != str(cur_val):
                    if cur_key in ["local_port", "dest_port"]:
                        setattr(edited_params, cur_key, int(new_val) if new_val.isdigit() else int(cur_val))
                    else:
                        setattr(edited_params, cur_key, new_val)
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

            status_msg = f"Transmitting write packet to {edited_params.module_ip}..."
            stdscr.refresh()

            success = write_usr_config(local_ip=local_ip, device_info=edited_params, password_str=current_password, interface=interface)
            if success:
                status_msg = f"SUCCESS: Configuration written to {edited_params.module_ip}!"
            else:
                status_msg = f"Write command sent to {edited_params.module_ip}. Device rebooting."
