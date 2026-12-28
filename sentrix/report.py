"""Saved reports, and the notification that opens them in the report window.

Every check (the login audit, the weekly sweep, clone and install checks)
saves its result as ~/.local/state/sentrix/reports/<time>-<kind>.json. The
report keeps the plain text and the same text split into sections, each
line with a severity, which is what the window (viewer.py) shows.

The notification is a GTK notification sent over D-Bus to GNOME Shell, and
nothing stays running to wait for the click: clicking it (or its "Open
report" button) makes GNOME start the report window through D-Bus
activation (the .desktop and D-Bus service files install.sh writes). On
desktops without org.gtk.Notifications a plain notification is sent; a click
on it opens the newest report through the same .desktop file.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from . import ui

APP_ID = "io.github.kumarsujay03.Sentrix"
STATE = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "sentrix"
REPORTS = STATE / "reports"
# reports from before 2.0 (plain text, one folder per kind)
LEGACY = {"boot": STATE / "boot", "sweep": STATE / "sweep"}
KEEP = {"boot": 60, "sweep": 30, "clone": 100, "install": 100, "scan": 100, "fix": 50}
KIND_TITLE = {"boot": "Login audit", "sweep": "Weekly sweep", "clone": "Clone check",
              "install": "Install check", "scan": "Scan", "fix": "Fix"}
SEVERITIES = ("high", "warn", "note", "ok", "info")

# ui.py colour codes -> severity, most severe first
_CODES = (("1;91", "high"), ("93", "warn"), ("92", "ok"))
_ANSI = re.compile(r"\033\[([0-9;]*)m")


def _line_sev(raw: str) -> str:
    codes = set(_ANSI.findall(raw))
    for code, sev in _CODES:
        if code in codes:
            return sev
    if "2" in codes:
        return "note"
    return "info"


def _plain_sev(line: str, section: str) -> str:
    """Severity for text without colour codes (reports saved before 2.0)."""
    s = line.strip()
    if s.startswith("! ") or "<- not you" in s or s.startswith(("HIGH ", "DANGER")):
        return "high"
    if section == "Verdict" and s.startswith("- ") or s.startswith(("WARN ", "REVIEW")):
        return "warn"
    if "All clear" in s or "No malware" in s or "LOOKS CLEAN" in s:
        return "ok"
    return "info"


def parse(text: str) -> tuple[str, list[str], list[dict]]:
    """Split report text (ui.py colours, or plain) into (title, header lines,
    sections). A section is {"title", "items"}; an item is {"text", "sev",
    "detail": [...]} where detail holds the more-indented lines under it."""
    title, head, sections = "", [], []
    cur = None
    base = None  # indent of the first item in the section
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).rstrip()
        if not line.strip():
            continue
        coloured = bool(_ANSI.search(raw))
        if not title and line.startswith("[ ") and "]" in line:
            title = line[2:line.index("]")].strip()
            rest = line[line.index("]") + 1:].strip()
            if rest:
                head.append(rest)
            continue
        if line.startswith("-- ") and (not coloured or "96" in _ANSI.findall(raw)):
            cur = {"title": line[3:].strip(), "items": []}
            sections.append(cur)
            base = None
            continue
        if cur is None:
            head.append(line.strip())
            continue
        indent = len(line) - len(line.lstrip())
        sev = _line_sev(raw) if coloured else _plain_sev(line, cur["title"])
        text_ = line.strip()
        if sev in ("high", "warn") and text_[:2] in ("! ", "- "):
            text_ = text_[2:]
        for word in ("HIGH ", "WARN ", "note "):  # the window shows these as a tag
            if text_.startswith(word) and sev != "info":
                text_ = text_[len(word):].lstrip()
        if base is None:
            base = indent
        if indent > base and cur["items"]:
            cur["items"][-1]["detail"].append(text_)
            # a warning in the detail lines makes the item a warning too
            item = cur["items"][-1]
            if SEVERITIES.index(sev) < SEVERITIES.index(item["sev"]) and sev in ("high", "warn"):
                item["sev"] = sev
            continue
        cur["items"].append({"text": text_, "sev": sev, "detail": []})
    return title, head, sections


def build(kind: str, text: str, verdict: str, summary: str, alerts: list[str] | None = None,
          notes: list[str] | None = None, **extra) -> dict:
    """A report from text made inside ui.colored(). verdict: alert, review or clear."""
    title, head, sections = parse(text)
    return {"version": 1, "kind": kind, "time": time.time(), "title": title or KIND_TITLE.get(kind, kind),
            "head": head, "verdict": verdict, "summary": summary, "alerts": alerts or [], "notes": notes or [],
            "sections": sections, "text": ui.strip(text), **extra}


def save(rep: dict) -> Path:
    REPORTS.mkdir(parents=True, exist_ok=True)
    kind = rep["kind"]
    stamp = dt.datetime.fromtimestamp(rep["time"]).strftime("%Y-%m-%d_%H%M%S")
    path = REPORTS / f"{stamp}-{kind}.json"
    n = 1
    while path.exists():  # two checks in the same second
        n += 1
        path = REPORTS / f"{stamp}-{kind}-{n}.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(rep, indent=1, ensure_ascii=False))
    tmp.replace(path)
    for old in sorted(REPORTS.glob(f"*-{kind}.json"))[:-KEEP.get(kind, 100)]:
        old.unlink(missing_ok=True)
    return path


def load(path: Path) -> dict:
    """A saved report; plain-text reports from before 2.0 are split into sections here."""
    path = Path(path)
    if path.suffix == ".json":
        return json.loads(path.read_text())
    text = path.read_text(errors="replace")
    kind = path.parent.name if path.parent.name in LEGACY else "boot"
    title, head, sections = parse(text)
    verdict_items = next((s["items"] for s in sections if s["title"] == "Verdict"), [])
    alerts = [i["text"] for i in verdict_items if i["sev"] == "high"]
    notes = [i["text"] for i in verdict_items if i["sev"] == "warn"]
    t = _stamp_time(path.stem) or path.stat().st_mtime
    return {"version": 0, "kind": kind, "time": t, "title": title or KIND_TITLE[kind], "head": head,
            "verdict": "alert" if alerts else "review" if notes else "clear",
            "summary": alerts[0] if alerts else notes[0] if notes else
                       next((i["text"] for i in verdict_items if i["sev"] == "ok"), verdict_items[0]["text"] if verdict_items else ""),
            "alerts": alerts, "notes": notes, "sections": sections, "text": text}


def _stamp_time(stem: str) -> float | None:
    try:
        return time.mktime(time.strptime(stem[:17], "%Y-%m-%d_%H%M%S"))
    except ValueError:
        return None


def all_reports(kinds: list[str] | None = None) -> list[tuple[float, str, Path]]:
    """(time, kind, path) of every saved report, newest first."""
    rows = []
    for p in REPORTS.glob("*.json"):
        m = re.match(r"(\d{4}-\d\d-\d\d_\d{6})-([a-z]+)", p.stem)
        if m and (t := _stamp_time(m.group(1))):
            rows.append((t, m.group(2), p))
    for kind, d in LEGACY.items():
        for p in d.glob("*.txt"):
            if t := _stamp_time(p.stem):
                rows.append((t, kind, p))
    if kinds:
        rows = [r for r in rows if r[1] in kinds]
    rows.sort(key=lambda r: (r[0], r[2].name), reverse=True)
    return rows


def latest(kind: str | None = None) -> Path | None:
    rows = all_reports([kind] if kind else None)
    return rows[0][2] if rows else None


# ------------------------------------------------------------ notification

def _gv(s: str) -> str:
    """A string in GVariant text format."""
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n") + "'"


def desktop_file() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "applications" / f"{APP_ID}.desktop"


def notify(title: str, body: str, path: Path | None, urgent: bool = False, tag: str = "sentrix") -> bool:
    """Show a notification and return at once. With a report, a click opens it."""
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS") and not os.path.exists(f"/run/user/{os.getuid()}/bus"):
        return False
    if path and desktop_file().exists() and shutil.which("gdbus"):
        target = _gv(str(path))
        n = (f"{{'title': <{_gv(title)}>, 'body': <{_gv(body)}>, "
             f"'priority': <{_gv('urgent' if urgent else 'normal')}>, "
             f"'default-action': <'app.open'>, 'default-action-target': <{target}>, "
             f"'buttons': <[{{'label': <'Open report'>, 'action': <'app.open'>, 'target': <{target}>}}]>}}")
        try:
            r = subprocess.run(["gdbus", "call", "--session", "--timeout", "10", "--dest", "org.gtk.Notifications",
                                "--object-path", "/org/gtk/Notifications", "--method",
                                "org.gtk.Notifications.AddNotification", APP_ID, tag, n],
                               capture_output=True, text=True, timeout=15)
            if r.returncode == 0:
                return True
        except (OSError, subprocess.TimeoutExpired):
            pass
    # no GTK notifications (another desktop): a plain one. Without -w nothing
    # waits for a click; the desktop-entry hint lets a click open the newest report.
    cmd = ["notify-send", "-a", "Sentrix", "-i", "security-low" if urgent else "security-high",
           "-u", "critical" if urgent else "normal"]
    if desktop_file().exists():
        cmd += ["-h", f"string:desktop-entry:{APP_ID}"]
    try:
        return subprocess.run(cmd + [title, body], capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


GTK_TEST = "import gi; gi.require_version('Gtk', '4.0'); from gi.repository import Gtk"
SYSTEM_PYTHONS = ("/usr/bin/python3", "/bin/python3", "/usr/local/bin/python3")


def has_display() -> bool:
    return bool(os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY"))


def gtk_here() -> bool:
    try:
        import gi
        gi.require_version("Gtk", "4.0")
        from gi.repository import Gtk  # noqa: F401
        return True
    except (ImportError, ValueError):
        return False


def gtk_python() -> str | None:
    """A Python that can load GTK 4: this one, or else the system Python.
    `apt install python3-gi` adds GTK only to /usr/bin/python3, so when a
    conda/pyenv/brew python3 comes first on PATH, this one can't see it."""
    import sys
    if gtk_here():
        return sys.executable
    # compared by path, not by the file it links to: a venv's python3 links to the
    # system binary yet can't see the system's packages
    for cand in SYSTEM_PYTHONS:
        if os.path.exists(cand) and cand != sys.executable:
            try:
                if subprocess.run([cand, "-c", GTK_TEST], capture_output=True, timeout=30).returncode == 0:
                    return cand
            except (OSError, subprocess.TimeoutExpired):
                continue
    return None


def run_window_with_gtk(argv: list[str]) -> None:
    """If this Python can't load GTK but the system one can, restart the same
    sentrix command with it (returns only when there's nothing better)."""
    import sys
    if gtk_here():
        return
    py = gtk_python()
    if py and py != sys.executable:
        bin_ = Path(__file__).resolve().parent.parent / "bin" / "sentrix"
        os.execv(py, [py, str(bin_), *argv])


def can_show_window() -> bool:
    return has_display() and gtk_here()


def why_no_window() -> str:
    """What stops the window, in plain words, with the fix."""
    import sys
    if not has_display():
        return ("there's no desktop session here (WAYLAND_DISPLAY and DISPLAY are empty, e.g. over SSH). "
                "Run it from a terminal inside the desktop.")
    return (f"the Python running Sentrix ({sys.executable}) can't load GTK 4, and no system Python with GTK 4 was "
            "found. Install it: sudo apt install python3-gi gir1.2-gtk-4.0 (Fedora: sudo dnf install python3-gobject "
            "gtk4, Arch: sudo pacman -S python-gobject gtk4). Then check with: sentrix app --check")
