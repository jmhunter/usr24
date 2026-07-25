"""
Interactive Modal Dialogs for Curses TUI
"""

import curses
from typing import List, Optional, Any
from .components import BaseModal
from ..models import DeviceConfig, SerialFraming, Parity


def prompt_input_modal(stdscr, title: str, default_val: Any) -> str:
    """Pop-up modal dialog for editing text/numeric parameter values."""
    modal = BaseModal(stdscr, f"Edit {title}", width=56, height=7)
    modal.draw_header()
    try:
        modal.win.addstr(3, 2, "Value: ")
    except curses.error:
        pass
    modal.draw_footer("[ENTER] Save  |  [ESC] Cancel  |  [^U] Clear")

    text = list(str(default_val))
    cursor_pos = len(text)
    curses.curs_set(1)

    input_win = curses.newwin(1, modal.box_w - 12, modal.start_y + 3, modal.start_x + 9)
    input_win.keypad(True)

    while True:
        input_win.erase()
        disp_str = "".join(text)
        try:
            input_win.addstr(0, 0, disp_str[:modal.box_w - 13])
            input_win.move(0, min(cursor_pos, modal.box_w - 13))
        except curses.error:
            pass
        input_win.refresh()

        key = input_win.getch()

        if key in (10, 13):  # Enter: Confirm
            break
        elif key == 27:      # ESC: Cancel
            text = list(str(default_val))
            break
        elif key == 21:      # Ctrl+U: Clear line
            text = []
            cursor_pos = 0
        elif key in (curses.KEY_LEFT, ord('h')):
            if cursor_pos > 0:
                cursor_pos -= 1
        elif key in (curses.KEY_RIGHT, ord('l')):
            if cursor_pos < len(text):
                cursor_pos += 1
        elif key in (curses.KEY_HOME, 1):
            cursor_pos = 0
        elif key in (curses.KEY_END, 5):
            cursor_pos = len(text)
        elif key in (curses.KEY_BACKSPACE, 127, 8):
            if cursor_pos > 0:
                text.pop(cursor_pos - 1)
                cursor_pos -= 1
        elif key in (curses.KEY_DC,):
            if cursor_pos < len(text):
                text.pop(cursor_pos)
        elif 32 <= key <= 126:
            if len(text) < modal.box_w - 14:
                text.insert(cursor_pos, chr(key))
                cursor_pos += 1

    curses.curs_set(0)
    res_str = "".join(text).strip()
    return res_str if res_str else str(default_val)


def prompt_picker_modal(stdscr, title: str, options: List[str], default_val: Optional[Any] = None) -> Optional[str]:
    """Pop-up modal dialog for selecting from a list of options."""
    modal = BaseModal(stdscr, f"Select {title}", width=46, height=len(options) + 4)
    sel = 0
    if default_val and str(default_val) in options:
        sel = options.index(str(default_val))

    while True:
        modal.draw_header()
        for idx, opt in enumerate(options):
            if idx == sel:
                modal.win.addstr(3 + idx, 4, f"> {opt} <", curses.color_pair(2) | curses.A_BOLD)
            else:
                modal.win.addstr(3 + idx, 4, f"  {opt}  ")
        modal.win.refresh()

        key = modal.win.getch()
        if key in [curses.KEY_UP, ord('k')]:
            sel = (sel - 1) % len(options)
        elif key in [curses.KEY_DOWN, ord('j')]:
            sel = (sel + 1) % len(options)
        elif key in [10, 13, ord(' ')]:
            return options[sel]
        elif key in [27, ord('q')]:
            return None


def prompt_password_modal(stdscr, default_pwd: str = "110415") -> Optional[str]:
    """Pop-up modal dialog for confirming/editing write password."""
    modal = BaseModal(stdscr, "Write Authorization Password", width=56, height=9)
    use_custom = False
    custom_chars = list(default_pwd)
    cursor_pos = len(custom_chars)

    while True:
        modal.draw_header("Only change if password was modified on module.")
        opt0_str = f" [x] Default Password ({default_pwd})" if not use_custom else f" [ ] Default Password ({default_pwd})"
        attr0 = curses.color_pair(2) | curses.A_BOLD if not use_custom else 0
        modal.win.addstr(4, 3, opt0_str[:modal.box_w - 6], attr0)

        cust_val = "".join(custom_chars)
        opt1_str = f" [x] Custom Password  : {cust_val}" if use_custom else f" [ ] Custom Password  : [ {cust_val} ]"
        attr1 = curses.color_pair(2) | curses.A_BOLD if use_custom else curses.A_DIM
        modal.win.addstr(5, 3, opt1_str[:modal.box_w - 6], attr1)

        modal.draw_footer("[Up/Dn] Mode | [Type] Custom | [ENTER] Transmit")

        if use_custom:
            curses.curs_set(1)
            try:
                modal.win.move(5, 27 + min(cursor_pos, max(0, modal.box_w - 30)))
            except curses.error:
                pass
        else:
            curses.curs_set(0)

        key = modal.win.getch()
        if key in (10, 13):
            curses.curs_set(0)
            return "".join(custom_chars).strip() if use_custom else default_pwd
        elif key in (27, ord('q'), ord('Q')):
            curses.curs_set(0)
            return None
        elif key in (curses.KEY_UP, curses.KEY_DOWN, 9, ord('k'), ord('j')):
            use_custom = not use_custom
        elif use_custom:
            if key in (curses.KEY_LEFT,):
                if cursor_pos > 0: cursor_pos -= 1
            elif key in (curses.KEY_RIGHT,):
                if cursor_pos < len(custom_chars): cursor_pos += 1
            elif key in (curses.KEY_BACKSPACE, 127, 8):
                if cursor_pos > 0:
                    custom_chars.pop(cursor_pos - 1)
                    cursor_pos -= 1
            elif key == 21:
                custom_chars = []
                cursor_pos = 0
            elif 32 <= key <= 126:
                if len(custom_chars) < 16:
                    custom_chars.insert(cursor_pos, chr(key))
                    cursor_pos += 1


def prompt_serial_format_modal(stdscr, current_fmt: str = "NONE/8/1") -> Optional[str]:
    """Modal dialog for editing Serial Framing (Parity, Data Bits, Stop Bits)."""
    framing = SerialFraming.from_str(current_fmt)
    parity_options = ["NONE", "ODD", "EVEN", "MARK", "SPACE"]
    databits_options = ["5", "6", "7", "8"]
    stopbits_options = ["1", "2"]

    par_idx = parity_options.index(framing.parity.name) if framing.parity.name in parity_options else 0
    db_idx = databits_options.index(str(framing.data_bits)) if str(framing.data_bits) in databits_options else 3
    sb_idx = stopbits_options.index(str(framing.stop_bits)) if str(framing.stop_bits) in stopbits_options else 0

    active_row = 0
    modal = BaseModal(stdscr, "Edit Serial Framing Format", width=58, height=9)

    while True:
        modal.draw_header()
        par_str = f" Parity    : < {parity_options[par_idx]:^5} >"
        attr0 = curses.color_pair(2) | curses.A_BOLD if active_row == 0 else 0
        modal.win.addstr(3, 3, par_str[:modal.box_w - 6], attr0)

        db_str = f" Data Bits : < {databits_options[db_idx]:^5} >"
        attr1 = curses.color_pair(2) | curses.A_BOLD if active_row == 1 else 0
        modal.win.addstr(4, 3, db_str[:modal.box_w - 6], attr1)

        sb_str = f" Stop Bits : < {stopbits_options[sb_idx]:^5} >"
        attr2 = curses.color_pair(2) | curses.A_BOLD if active_row == 2 else 0
        modal.win.addstr(5, 3, sb_str[:modal.box_w - 6], attr2)

        modal.draw_footer("[Up/Dn] Field | [Left/Right] Change | [ENTER] Save")

        key = modal.win.getch()
        if key in (10, 13):
            break
        elif key in (27, ord('q'), ord('Q')):
            return None
        elif key in (curses.KEY_UP, ord('k')):
            active_row = (active_row - 1) % 3
        elif key in (curses.KEY_DOWN, ord('j'), 9):
            active_row = (active_row + 1) % 3
        elif key in (curses.KEY_LEFT, ord('h')):
            if active_row == 0: par_idx = (par_idx - 1) % len(parity_options)
            elif active_row == 1: db_idx = (db_idx - 1) % len(databits_options)
            elif active_row == 2: sb_idx = (sb_idx - 1) % len(stopbits_options)
        elif key in (curses.KEY_RIGHT, ord('l')):
            if active_row == 0: par_idx = (par_idx + 1) % len(parity_options)
            elif active_row == 1: db_idx = (db_idx + 1) % len(databits_options)
            elif active_row == 2: sb_idx = (sb_idx + 1) % len(stopbits_options)

    return f"{parity_options[par_idx]}/{databits_options[db_idx]}/{stopbits_options[sb_idx]}"


def prompt_debug_modal(stdscr, dev: Optional[DeviceConfig]):
    """Modal dialog showing raw 35-byte payload hex and byte breakdown."""
    if not dev or not dev.raw_data:
        return

    raw = dev.raw_data
    h, w = stdscr.getmaxyx()
    box_h = min(20, max(10, h - 2))
    box_w = min(74, max(40, w - 4))
    modal = BaseModal(stdscr, "Raw Packet & Byte Offset Inspector", width=box_w, height=box_h)
    modal.draw_header(f"Hex: {raw.hex()}")

    mode_str = dev.work_mode.to_display_string()
    fmt_str = str(dev.serial_format)
    baud_val = dev.baud_rate

    lines = [
        f" [00..05] MAC Address    : {dev.mac}",
        f" [06]     Version        : 0x{raw[6]:02X} (v{dev.version})",
        f" [07..10] Dest IP        : {dev.dest_ip} (Hex: {raw[7:11].hex()})",
        f" [11..12] Dest Port      : {dev.dest_port} (Hex: {raw[11:13].hex()})",
        f" [13..16] Module IP      : {dev.module_ip} (Hex: {raw[13:17].hex()})",
        f" [17..18] Local Port     : {dev.local_port} (Hex: {raw[17:19].hex()})",
        f" [19..22] Gateway IP     : {dev.gateway} (Hex: {raw[19:23].hex()})",
        f" [23]     Work Mode      : 0x{raw[23]:02X} ({mode_str})",
        f" [24..26] Baud Rate      : {baud_val} (Hex: {raw[24:27].hex()})",
        f" [27]     UART Format    : 0x{raw[27]:02X} ({fmt_str})",
        f" [28]     Byte 28        : 0x{raw[28]:02X} ({raw[28]})",
        f" [29..30] Magic/Chk      : {raw[29:31].hex()}",
        f" [31..34] Subnet Mask    : {dev.subnet_mask} (Hex: {raw[31:35].hex()})"
    ]

    top_idx = 0
    max_visible = max(1, modal.box_h - 5)

    while True:
        for i in range(max_visible):
            l_idx = top_idx + i
            row_y = 4 + i
            if l_idx < len(lines) and row_y < modal.box_h - 1:
                try:
                    modal.win.addstr(row_y, 2, f"{lines[l_idx]:<{modal.box_w - 4}}"[:modal.box_w - 4])
                except curses.error:
                    pass

        modal.draw_footer("[UP/DN] Scroll  [ESC/ENTER/D] Close")
        key = modal.win.getch()

        if key in (27, 10, 13, ord('q'), ord('Q'), ord('d'), ord('D')):
            break
        elif key in (curses.KEY_UP, ord('k')):
            if top_idx > 0: top_idx -= 1
        elif key in (curses.KEY_DOWN, ord('j')):
            if top_idx + max_visible < len(lines): top_idx += 1
