"""Scan progress display — ANSI progress bars for kosty audit.

Pure stdlib, no external dependencies. Writes to stderr only so
stdout remains clean for --output json/csv piping.

Renders only when stderr is a TTY. Silent when piped or redirected.

Single account: one bar advancing check by check.
Multi-account:  one bar per account, stacked vertically.
"""

import shutil
import sys
import threading
import time
from typing import Dict, List

_RESET  = "\033[0m"
_GREEN  = "\033[32m"
_CYAN   = "\033[36m"
_DIM    = "\033[2m"
_BOLD   = "\033[1m"
_CLEAR  = "\033[2K"
_UP     = "\033[1A"

BAR_WIDTH = 30
FILL  = "#"
EMPTY = "-"


def _bar(done: int, total: int) -> str:
    """Render a fixed-width ASCII progress bar."""
    if total == 0:
        return EMPTY * BAR_WIDTH
    filled = int(BAR_WIDTH * done / total)
    return FILL * filled + EMPTY * (BAR_WIDTH - filled)


def _is_tty() -> bool:
    """Return True only when stderr is an interactive terminal.

    Guards all rendering so piped output (--output json > file) stays clean.
    """
    return hasattr(sys.stderr, 'isatty') and sys.stderr.isatty()


class SingleAccountProgress:
    """One progress bar for a single-account scan.

    Disabled automatically when --debug is active so debug lines
    don't interleave with the \r-based bar rendering.

    Example (on TTY):
      Scanning  [##########--------------------]   67/151  IAM
    """

    def __init__(self, total: int, debug: bool = False):
        self._total = total
        self._done = 0
        self._service = ""
        self._lock = threading.Lock()
        self._active = _is_tty() and not debug
        if self._active:
            sys.stderr.write("\n")
            sys.stderr.flush()

    def update(self, service: str = ""):
        """Increment the counter and redraw the bar. Called after each check completes."""
        if not self._active:
            return
        with self._lock:
            self._done += 1
            self._service = service
            self._draw()

    def _draw(self):
        bar = _bar(self._done, self._total)
        svc = (self._service or "")[:18].ljust(18)
        line = (
            f"\r{_CYAN}Scanning{_RESET}  "
            f"[{_GREEN}{bar}{_RESET}]  "
            f"{_BOLD}{self._done:>4}/{self._total}{_RESET}  "
            f"{_DIM}{svc}{_RESET}"
        )
        sys.stderr.write(line)
        sys.stderr.flush()

    def finish(self):
        """Draw the final state of the bar and move to a new line."""
        if not self._active:
            return
        with self._lock:
            self._draw()
            sys.stderr.write("\n")
            sys.stderr.flush()


class MultiAccountProgress:
    """Stacked progress bars for multi-account scans.

    Disabled automatically when --debug is active.

    Example (on TTY):
      123456789012  [##########--------------------]   40/151   26%
      987654321098  [####################----------]   89/151   58%
    """

    # At most one redraw per interval: every bar is redrawn each time, so
    # 100 accounts x 200 check runs wrote hundreds of MB to the terminal.
    REDRAW_INTERVAL = 0.2

    def __init__(self, accounts: List[str], total_checks: int, debug: bool = False):
        self._accounts = list(accounts)
        self._total = total_checks
        self._done: Dict[str, int] = {a: 0 for a in accounts}
        self._lock = threading.Lock()
        self._active = _is_tty() and not debug
        self._last_draw = 0.0
        # More bars than the screen has lines: the cursor-up redraw breaks,
        # so show one aggregate line instead.
        self._aggregate = len(self._accounts) > max(shutil.get_terminal_size((80, 24)).lines - 2, 1)
        if self._active:
            sys.stderr.write("\n" * self._lines())
            sys.stderr.flush()

    def _lines(self) -> int:
        return 1 if self._aggregate else len(self._accounts)

    def update(self, account_id: str):
        """Count one finished check for an account; redraw at most every REDRAW_INTERVAL."""
        if not self._active:
            return
        with self._lock:
            self._done[account_id] = self._done.get(account_id, 0) + 1
            now = time.monotonic()
            if now - self._last_draw >= self.REDRAW_INTERVAL:
                self._last_draw = now
                self._draw()

    def _draw(self):
        sys.stderr.write(_UP * self._lines())
        if self._aggregate:
            finished = sum(1 for a in self._accounts if self._done.get(a, 0) >= self._total)
            done = sum(self._done.values())
            total = self._total * len(self._accounts)
            pct = int(100 * done / total) if total else 0
            sys.stderr.write(f"\r{_CLEAR}{_BOLD}{finished}/{len(self._accounts)}{_RESET} accounts done  "
                             f"[{_GREEN}{_bar(done, total)}{_RESET}]  {_DIM}{pct:>3}%{_RESET}\n")
            sys.stderr.flush()
            return
        for acc in self._accounts:
            done = self._done.get(acc, 0)
            bar = _bar(done, self._total)
            pct = int(100 * done / self._total) if self._total else 0
            line = (
                f"\r{_CLEAR}"
                f"{_DIM}{acc}{_RESET}  "
                f"[{_GREEN}{bar}{_RESET}]  "
                f"{_BOLD}{done:>4}/{self._total}{_RESET}  "
                f"{_DIM}{pct:>3}%{_RESET}\n"
            )
            sys.stderr.write(line)
        sys.stderr.flush()

    def finish(self):
        """Draw the final state of all bars."""
        if not self._active:
            return
        with self._lock:
            self._draw()
