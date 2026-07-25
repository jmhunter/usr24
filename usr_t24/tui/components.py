"""
Curses Base UI Components & Modals
"""

import curses
from typing import Tuple


def init_curses_colors():
    """Initialize curses color pairs."""
    curses.use_default_colors()
    curses.init_pair(1, curses.COLOR_WHITE, curses.COLOR_BLUE)   # Header / Footer bars
    curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_WHITE)  # Selection highlight
    curses.init_pair(3, curses.COLOR_GREEN, -1)                  # Status / Success
    curses.init_pair(4, curses.COLOR_RED, -1)                    # Alerts / Errors
    curses.init_pair(5, curses.COLOR_YELLOW, -1)                 # High-visibility keys


class BaseModal:
    """Base class for centered pop-up modal dialogs."""

    def __init__(self, stdscr, title: str, width: int = 56, height: int = 8):
        self.stdscr = stdscr
        self.title = title
        h, w = stdscr.getmaxyx()
        self.box_h = min(height, max(4, h - 2))
        self.box_w = min(width, max(20, w - 4))
        self.start_y = max(0, (h - self.box_h) // 2)
        self.start_x = max(0, (w - self.box_w) // 2)

        self.win = curses.newwin(self.box_h, self.box_w, self.start_y, self.start_x)
        self.win.keypad(True)

    def draw_header(self, subtitle: str = ""):
        self.win.erase()
        self.win.box()
        try:
            self.win.addstr(1, 2, f" {self.title} ", curses.A_BOLD | curses.color_pair(1))
            if subtitle:
                self.win.addstr(2, 2, subtitle[:self.box_w - 4], curses.A_DIM)
                self.win.addstr(3, 2, "-" * max(0, self.box_w - 4), curses.A_DIM)
        except curses.error:
            pass

    def draw_footer(self, legend: str):
        try:
            lx = max(1, (self.box_w - len(legend)) // 2)
            self.win.addstr(self.box_h - 2, lx, legend[:max(0, self.box_w - 2)], curses.color_pair(5))
        except curses.error:
            pass
        self.win.refresh()
