"""A one-line live status in the terminal: spinner, bar, count, what's being
read. Shown on stderr only when it's a terminal, so notifications, timers,
hooks piped elsewhere and --json output stay clean. When a step finishes,
one short line says what it did and how long it took.

    with progress.Step("Reading files", total=n) as p:
        for f in files:
            p.advance(detail=f)
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import threading
import time

# SENTRIX_PROGRESS_JSON=1: one JSON object per line on stderr instead of the
# terminal line, for the Sentrix app's scan screen
JSON = bool(os.environ.get("SENTRIX_PROGRESS_JSON"))
ENABLED = (not JSON and sys.stderr.isatty() and not os.environ.get("SENTRIX_NO_PROGRESS")
           and os.environ.get("TERM") != "dumb")
COLOR = ENABLED and "NO_COLOR" not in os.environ
# braille spinner and block bar, built from code points so the source stays ASCII
SPIN = [chr(c) for c in (0x280B, 0x2819, 0x2839, 0x2838, 0x283C, 0x2834, 0x2826, 0x2827, 0x2807, 0x280F)]
FULL, EMPTY, TICK, CROSS, ELLIPSIS = chr(0x2588), chr(0x2591), chr(0x2713), chr(0x2717), chr(0x2026)
_lock = threading.Lock()
_active: list["Step"] = []


def _emit(ev: str, **kw) -> None:
    with _lock:
        try:
            sys.stderr.write(json.dumps({"ev": ev, **kw}) + "\n")
            sys.stderr.flush()
        except (OSError, ValueError):
            pass


def _c(code: str, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if COLOR else s


def _fit(s: str, n: int) -> str:
    if n <= 1:
        return ""
    return s if len(s) <= n else ELLIPSIS + s[-(n - 1):]


def _secs(t: float) -> str:
    return f"{t:.1f} s" if t < 60 else f"{int(t // 60)} min {int(t % 60):02d} s"


class Step:
    def __init__(self, label: str, total: int | None = None, done_text: str | None = None, quiet_done: bool = False,
                 detail: str = ""):
        self.label, self.total, self.done_text, self.quiet_done = label, total, done_text, quiet_done
        self.count, self.detail = 0, detail
        self.failed = False
        self.t0 = time.time()
        self._stop = threading.Event()
        self._thread = None
        self._sent = 0.0

    def _json(self, force: bool = False) -> None:
        now = time.time()
        if JSON and (force or now - self._sent > 0.15):
            self._sent = now
            _emit("update", label=self.label, detail=str(self.detail)[:200], count=self.count, total=self.total)

    # ------------------------------------------------------------ api
    def advance(self, n: int = 1, detail: str | None = None) -> None:
        self.count += n
        if detail is not None:
            self.detail = detail
        self._json()

    def update(self, detail: str | None = None, total: int | None = None, label: str | None = None) -> None:
        if detail is not None:
            self.detail = detail
        if total is not None:
            self.total = total
        if label is not None:
            self.label = label
        self._json()

    def done(self, text: str) -> None:
        """What to print when the step ends (e.g. "Read 96 packages")."""
        self.done_text = text
        self.failed = False

    def fail(self, text: str) -> None:
        """The step didn't work: end with a red cross instead of a tick."""
        self.done_text = text
        self.failed = True

    # ------------------------------------------------------- drawing
    def _line(self, frame: int) -> str:
        width = shutil.get_terminal_size((100, 20)).columns
        spin = _c("96", SPIN[frame % len(SPIN)])
        el = _c("2", _secs(time.time() - self.t0))
        head = f"{spin} {self.label}"
        plain = 2 + len(self.label)
        if self.total:
            frac = min(1.0, self.count / max(1, self.total))
            bw = 18
            fill = int(frac * bw)
            bar = _c("96", FULL * fill) + _c("2", EMPTY * (bw - fill))
            cnt = f"{self.count}/{self.total}"
            head += f"  {bar} {int(frac * 100):3d}%  {cnt}"
            plain += 2 + bw + 6 + len(cnt)
        elif self.count:
            head += f"  {self.count}"
            plain += 2 + len(str(self.count))
        head += "  " + el
        plain += 2 + len(_secs(time.time() - self.t0))
        room = width - plain - 3
        if self.detail and room > 8:
            head += "  " + _c("2", _fit(str(self.detail).replace("\n", " "), room))
        return head

    def _run(self) -> None:
        frame = 0
        while not self._stop.wait(0.08):
            with _lock:
                if _active and _active[-1] is self:
                    sys.stderr.write("\r\033[2K" + self._line(frame))
                    sys.stderr.flush()
            frame += 1

    def __enter__(self) -> "Step":
        if JSON:
            _emit("start", label=self.label, total=self.total, detail=str(self.detail)[:200])
        if ENABLED:
            with _lock:
                if _active:  # a step inside another: clear the outer one's line
                    sys.stderr.write("\r\033[2K")
                _active.append(self)
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if JSON:
            _emit("done", label=self.label, text=self.done_text or self.label, failed=self.failed or exc_type is not None,
                  secs=round(time.time() - self.t0, 1))
        if not ENABLED:
            return
        self._stop.set()
        if self._thread:
            self._thread.join(0.5)
        with _lock:
            if self in _active:
                _active.remove(self)
            sys.stderr.write("\r\033[2K")
            if not self.quiet_done and exc_type is None:
                text = self.done_text or self.label
                mark = _c("91", CROSS) if self.failed else _c("92", TICK)
                sys.stderr.write(mark + " " + _c("2", f"{text} ({_secs(time.time() - self.t0)})") + "\n")
            sys.stderr.flush()


def note(text: str) -> None:
    """A short line between steps (only in a terminal)."""
    if JSON:
        _emit("note", text=text)
    elif ENABLED:
        with _lock:
            sys.stderr.write("\r\033[2K" + _c("2", text) + "\n")
            sys.stderr.flush()
