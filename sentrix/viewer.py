"""The Sentrix app (GTK 4): status, scans, activity and reports.

`sentrix app` (or the Sentrix launcher) opens the Overview; `sentrix report`
and a click on a Sentrix notification open a report. GNOME starts it for a
notification click through D-Bus activation (`sentrix viewer
--gapplication-service`). Scans run as `sentrix sweep` / `sentrix scan` child
processes that stream their progress as JSON lines (SENTRIX_PROGRESS_JSON),
so the window shows each step live. The process quits when its window
closes, and a running scan stops with it.

Palette: "Obsidian" from the Figma file "Sentrix report window".
"""
from __future__ import annotations

import datetime as dt
import math
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

from . import __version__, report  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin" / "sentrix"
MARK = ROOT / "share" / "sentrix-mark.svg"

C = {
    "base": "#0C0C0D", "raised": "#111113", "panel": "#161618", "hover": "#1E1E21",
    "hair": "#242427", "strong": "#323236",
    "text": "#EDEDEF", "text2": "#A1A1A6", "muted": "#6B6B70", "accent": "#E8E8EA",
    "high": "#E26D6D", "high_t": "#241617", "warn": "#D4A35A", "warn_t": "#231D14",
    "ok": "#82B497", "ok_t": "#15201A",
}
TONE_RGB = {k: tuple(int(C[v][i:i + 2], 16) / 255 for i in (1, 3, 5))
            for k, v in (("ok", "ok"), ("warn", "warn"), ("bad", "high"), ("idle", "muted"), ("line", "strong"))}

CSS = f"""
window.sentrix {{ background-color: {C['base']}; color: {C['text']}; }}
window.sentrix, window.sentrix label, window.sentrix button {{ font-family: "Ubuntu Sans", "Cantarell", sans-serif; }}
window.sentrix .mono {{ font-family: "Ubuntu Sans Mono", "DejaVu Sans Mono", monospace; }}
window.sentrix headerbar {{
  background: {C['raised']}; box-shadow: none; min-height: 46px; border-bottom: 1px solid {C['hair']}; color: {C['text']};
}}
window.sentrix headerbar windowcontrols button {{ color: {C['text2']}; }}
.brand {{ font-weight: 800; letter-spacing: 2px; font-size: 10.5pt; }}
.crumb {{ color: {C['muted']}; font-size: 10.5pt; }}

.sidebar {{ background-color: {C['raised']}; border-right: 1px solid {C['hair']}; padding: 14px 10px; }}
button.nav {{
  background: transparent; background-image: none; border: none; box-shadow: none; border-radius: 8px;
  padding: 9px 12px; min-height: 0; color: {C['text2']}; font-size: 10.5pt; font-weight: 500;
}}
button.nav:hover {{ background-color: {C['hover']}; color: {C['text']}; }}
button.nav.active {{ background-color: {C['panel']}; color: {C['text']}; box-shadow: inset 0 0 0 1px {C['hair']}; }}
.nav-badge {{ font-size: 8.5pt; color: {C['warn']}; }}
.version {{ color: {C['muted']}; font-size: 8.5pt; }}

.page {{ padding: 24px 28px; }}
.h1 {{ font-size: 19pt; font-weight: 700; color: {C['text']}; }}
.h2 {{ font-size: 12.5pt; font-weight: 700; color: {C['text']}; }}
.h3 {{ font-size: 10.5pt; font-weight: 600; color: {C['text']}; }}
.sub {{ color: {C['text2']}; font-size: 10.5pt; }}
.muted {{ color: {C['muted']}; font-size: 9.5pt; }}
.caps {{ color: {C['muted']}; font-size: 8.5pt; font-weight: 700; letter-spacing: 1.5px; }}

.card {{ background-color: {C['panel']}; border: 1px solid {C['hair']}; border-radius: 12px; padding: 16px 18px; }}
.hero {{ background-color: {C['panel']}; border: 1px solid {C['hair']}; border-radius: 14px; padding: 22px 24px; }}
.hero.bad {{ background-color: {C['high_t']}; border-color: alpha({C['high']}, 0.35); }}
.hero.warn {{ background-color: {C['warn_t']}; border-color: alpha({C['warn']}, 0.30); }}
.hero.ok {{ border-color: alpha({C['ok']}, 0.25); }}
.big {{ font-size: 15pt; font-weight: 700; }}
.big.ok {{ color: {C['ok']}; }}
.big.warn {{ color: {C['warn']}; }}
.big.bad {{ color: {C['high']}; }}
.big.idle {{ color: {C['text']}; }}
.stat {{ font-size: 15pt; font-weight: 700; color: {C['text']}; }}

.chip {{ border-radius: 99px; padding: 2px 10px; font-size: 8.5pt; font-weight: 700; }}
.chip.ok {{ color: {C['ok']}; background-color: {C['ok_t']}; }}
.chip.warn {{ color: {C['warn']}; background-color: {C['warn_t']}; }}
.chip.bad {{ color: {C['high']}; background-color: {C['high_t']}; }}
.chip.idle {{ color: {C['text2']}; background-color: {C['hover']}; }}
.dot {{ min-width: 8px; min-height: 8px; border-radius: 99px; background-color: {C['strong']}; }}
.dot.ok {{ background-color: {C['ok']}; }}
.dot.warn {{ background-color: {C['warn']}; }}
.dot.bad {{ background-color: {C['high']}; }}
.ok-text {{ color: {C['ok']}; }}
.warn-text {{ color: {C['warn']}; }}
.bad-text {{ color: {C['high']}; }}

window.sentrix button.primary {{
  background: {C['accent']}; background-image: none; color: {C['base']}; border: none; border-radius: 9px;
  box-shadow: none; padding: 9px 20px; min-height: 0; font-weight: 700;
}}
window.sentrix button.primary:hover {{ background: #FFFFFF; }}
window.sentrix button.primary:disabled {{ background: {C['strong']}; color: {C['muted']}; }}
window.sentrix button.ghost {{
  background: {C['panel']}; background-image: none; color: {C['text']}; border: 1px solid {C['strong']};
  border-radius: 9px; box-shadow: none; padding: 8px 16px; min-height: 0; font-weight: 600;
}}
window.sentrix button.ghost:hover {{ background: {C['hover']}; }}
window.sentrix button.ghost:disabled {{ color: {C['muted']}; }}
window.sentrix button.link {{
  background: transparent; background-image: none; border: none; box-shadow: none; padding: 2px 4px;
  min-height: 0; color: {C['text2']}; font-weight: 600;
}}
window.sentrix button.link:hover {{ color: {C['text']}; }}
window.sentrix button.option {{
  background: {C['panel']}; background-image: none; border: 1px solid {C['hair']}; border-radius: 14px;
  box-shadow: none; padding: 20px; min-height: 0; color: {C['text']};
}}
window.sentrix button.option:hover {{ background: {C['hover']}; border-color: {C['strong']}; }}
window.sentrix button.filter {{
  background: transparent; background-image: none; border: 1px solid {C['hair']}; border-radius: 99px;
  box-shadow: none; padding: 4px 14px; min-height: 0; color: {C['text2']}; font-size: 9.5pt;
}}
window.sentrix button.filter.active {{ background: {C['accent']}; color: {C['base']}; border-color: {C['accent']}; }}

row.event, button.event {{
  background: transparent; background-image: none; border: none; box-shadow: none; border-radius: 10px;
  padding: 10px 12px; min-height: 0; color: {C['text']};
}}
button.event:hover {{ background-color: {C['hover']}; }}
.event-icon {{ background-color: {C['hover']}; border-radius: 9px; min-width: 34px; min-height: 34px; color: {C['text2']}; }}
.event-icon.bad {{ background-color: {C['high_t']}; color: {C['high']}; }}
.event-icon.warn {{ background-color: {C['warn_t']}; color: {C['warn']}; }}
.event-icon.ok {{ background-color: {C['ok_t']}; color: {C['ok']}; }}
.day {{ color: {C['muted']}; font-size: 8.5pt; font-weight: 700; letter-spacing: 1.5px; margin-top: 10px; }}

expander.check {{ background-color: {C['panel']}; border: 1px solid {C['hair']}; border-radius: 10px; padding: 4px 6px; }}
expander.check > title {{ padding: 8px 6px; }}
expander.check > title > arrow {{ color: {C['muted']}; }}
.line {{ font-size: 10pt; color: {C['text']}; }}
.line.note {{ color: {C['text2']}; }}
.detail {{ font-size: 9pt; color: {C['muted']}; }}

.steprow {{ padding: 4px 0; }}
.step-pending {{ color: {C['muted']}; }}
.step-run {{ color: {C['text']}; font-weight: 600; }}
.step-done {{ color: {C['text2']}; }}
window.sentrix progressbar trough {{ background-color: {C['hover']}; border-radius: 99px; min-height: 6px; }}
window.sentrix progressbar progress {{ background-color: {C['ok']}; border-radius: 99px; min-height: 6px; }}
window.sentrix scrollbar slider {{ background-color: {C['strong']}; border-radius: 99px; min-width: 4px; }}
window.sentrix scrollbar {{ background: transparent; border: none; }}
window.sentrix switch {{ background: {C['strong']}; border: none; }}
window.sentrix switch:checked {{ background: {C['ok']}; }}
window.sentrix switch slider {{ background: {C['text']}; }}
window.sentrix checkbutton check {{ background: {C['hover']}; border: 1px solid {C['strong']}; color: {C['base']}; }}
window.sentrix checkbutton check:checked {{ background: {C['ok']}; border-color: {C['ok']}; }}
window.sentrix checkbutton label {{ color: {C['text2']}; }}
window.sentrix entry, window.sentrix spinbutton, window.sentrix dropdown button {{
  background: {C['hover']}; background-image: none; color: {C['text']}; border: 1px solid {C['strong']};
  border-radius: 8px; box-shadow: none;
}}
window.sentrix spinbutton button {{ background: transparent; border: none; box-shadow: none; color: {C['text2']}; }}
.line.bad-text {{ color: {C['high']}; }}
.line.warn-text {{ color: {C['warn']}; }}
.line.ok-text {{ color: {C['ok']}; }}
"""

# ------------------------------------------------------------- report words
KIND_ICON = {"clone": "folder-download-symbolic", "install": "package-x-generic-symbolic",
             "scan": "folder-saved-search-symbolic", "boot": "system-lock-screen-symbolic",
             "sweep": "security-high-symbolic", "fix": "view-refresh-symbolic"}
TONE = {"clear": "ok", "review": "warn", "alert": "bad"}


def verdict_words(kind: str, verdict: str) -> str:
    if kind in ("clone", "install", "scan"):
        return {"clear": "Safe", "review": "Review", "alert": "Unsafe"}.get(verdict, verdict)
    if kind == "boot":
        return {"clear": "All clear", "review": "Notes", "alert": "Check this"}.get(verdict, verdict)
    if kind == "fix":
        return {"clear": "All fixed", "review": "Partly fixed", "alert": "Not fixed"}.get(verdict, verdict)
    return {"clear": "Clean", "review": "Review", "alert": "Threat found"}.get(verdict, verdict)


def nice_title(r: dict) -> str:
    kind, title = r.get("kind", ""), r.get("title", "")
    target = r.get("target") or ""
    name = Path(target).name if target and "://" not in target else target.rstrip("/").split("/")[-1] if target else ""
    if kind == "boot":
        return "Login check"
    if kind == "fix":
        return "Fixed security bugs"
    if kind == "sweep":
        return {"quick": "Quick system scan", "full": "Full system scan",
                "standard": "Weekly system scan"}.get(r.get("scope", ""), "System scan")
    if kind == "clone":
        return f"Cloned {name}" if name else "Clone check"
    if kind == "scan":
        return f"Scanned {name}" if name else "Folder scan"
    if kind == "install":
        m = re.match(r"Install check:\s*(.+)", title)
        if m:
            return f"Install in {m.group(1)}"
        m = re.match(r"Install check \((\w+)\)", title)
        return f"{m.group(1)} install" if m else "Install check"
    return title or "Report"


def ago(t: float) -> str:
    d = time.time() - t
    if d < 60:
        return "just now"
    if d < 3600:
        return f"{int(d // 60)} min ago"
    when = dt.datetime.fromtimestamp(t)
    today = dt.date.today()
    if when.date() == today:
        return f"{int(d // 3600)} h ago" if d < 6 * 3600 else f"today {when:%H:%M}"
    if when.date() == today - dt.timedelta(days=1):
        return f"yesterday {when:%H:%M}"
    if d < 6 * 86400:
        return f"{when:%A %H:%M}"
    return f"{when:%d %b %H:%M}"


def day_label(t: float) -> str:
    d = dt.datetime.fromtimestamp(t).date()
    today = dt.date.today()
    if d == today:
        return "TODAY"
    if d == today - dt.timedelta(days=1):
        return "YESTERDAY"
    return d.strftime("%A %d %B").upper()


class Index:
    """Saved reports, loaded once and re-read only when a file changes."""

    def __init__(self):
        self.cache: dict[Path, tuple[float, dict]] = {}

    def rows(self, kinds: list[str] | None = None, limit: int | None = None) -> list[dict]:
        out = []
        for t, kind, p in report.all_reports(kinds):
            try:
                m = p.stat().st_mtime
                hit = self.cache.get(p)
                if not hit or hit[0] != m:
                    hit = (m, report.load(p))
                    self.cache[p] = hit
                r = dict(hit[1])
                r["path"] = p
                r.setdefault("kind", kind)
                r["time"] = r.get("time") or t
                out.append(r)
            except (OSError, ValueError):
                continue
            if limit and len(out) >= limit:
                break
        return out

    def latest(self, kind: str) -> dict | None:
        rows = self.rows([kind], limit=1)
        return rows[0] if rows else None


# ------------------------------------------------------------- small widgets
def label(text: str, *classes: str, wrap: bool = False, xalign: float = 0, select: bool = False,
          ellipsize: bool = False) -> Gtk.Label:
    lab = Gtk.Label(label=text, xalign=xalign, wrap=wrap, selectable=select)
    if wrap:
        lab.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    if ellipsize:
        lab.set_ellipsize(Pango.EllipsizeMode.END)
    for c in classes:
        lab.add_css_class(c)
    return lab


def box(vertical: bool = True, spacing: int = 0, *classes: str, **kw) -> Gtk.Box:
    b = Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL,
                spacing=spacing, **kw)
    for c in classes:
        b.add_css_class(c)
    return b


def button(text: str, kind: str = "ghost", cb=None, icon: str | None = None) -> Gtk.Button:
    b = Gtk.Button()
    if icon:
        inner = box(False, 8)
        img = Gtk.Image.new_from_icon_name(icon)
        inner.append(img)
        inner.append(Gtk.Label(label=text))
        b.set_child(inner)
    else:
        b.set_label(text)
    b.add_css_class(kind)
    if cb:
        b.connect("clicked", lambda *_: cb())
    return b


def chip(text: str, tone: str) -> Gtk.Label:
    c = label(text, "chip", tone)
    c.set_valign(Gtk.Align.CENTER)
    return c


def dot(tone: str) -> Gtk.Box:
    d = Gtk.Box(valign=Gtk.Align.CENTER)
    d.add_css_class("dot")
    d.add_css_class(tone)
    return d


def clear(b: Gtk.Box) -> None:
    while (c := b.get_first_child()) is not None:
        b.remove(c)


def scrolled(child: Gtk.Widget) -> Gtk.ScrolledWindow:
    sw = Gtk.ScrolledWindow(hexpand=True, vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
    sw.set_child(child)
    return sw


# Drawing the shield and the radar needs GTK's cairo bridge for Python
# (python3-gi-cairo on Debian/Ubuntu). Without it every draw raises
# "Couldn't find foreign struct converter for 'cairo.Context'", so plain
# icons and a spinner stand in.
try:
    gi.require_foreign("cairo")
    CAIRO = True
except (ImportError, ValueError, AttributeError):
    CAIRO = False


class IconShield(Gtk.Image):
    """The status shield as a themed icon (no cairo)."""
    ICONS = {"ok": "security-high-symbolic", "warn": "dialog-warning-symbolic", "bad": "dialog-error-symbolic",
             "idle": "security-medium-symbolic"}

    def __init__(self, size: int = 76):
        super().__init__()
        self.set_pixel_size(int(size * 0.8))
        self.set_size_request(size, size)
        self.set_tone("idle")

    def set_tone(self, tone: str) -> None:
        self.set_from_icon_name(self.ICONS.get(tone, self.ICONS["idle"]))
        for t in ("ok", "warn", "bad"):
            self.remove_css_class(f"{t}-text")
        if tone in ("ok", "warn", "bad"):
            self.add_css_class(f"{tone}-text")


class SpinnerRadar(Gtk.Box):
    """The scan animation as a big spinner (no cairo); same calls as Radar."""

    def __init__(self, size: int = 250):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.set_size_request(size, size)
        self.set_valign(Gtk.Align.CENTER)
        self.spin = Gtk.Spinner()
        self.spin.set_size_request(size // 3, size // 3)
        self.spin.set_halign(Gtk.Align.CENTER)
        self.spin.set_vexpand(True)
        self.icon = IconShield(size // 3)
        self.icon.set_visible(False)
        self.append(self.spin)
        self.append(self.icon)
        self.running, self.tone, self.frac = False, "ok", None

    def start(self) -> None:
        self.running, self.tone, self.frac = True, "ok", 0.0
        self.icon.set_visible(False)
        self.spin.set_visible(True)
        self.spin.start()

    def stop(self, tone: str) -> None:
        self.running, self.tone, self.frac = False, tone, 1.0
        self.spin.stop()
        self.spin.set_visible(False)
        self.icon.set_tone(tone)
        self.icon.set_visible(True)

    def blip(self) -> None:
        pass


class Shield(Gtk.DrawingArea):
    """The status shield on the Overview: a tick, a ! or a ?."""

    def __init__(self, size: int = 76):
        super().__init__()
        self.set_content_width(size)
        self.set_content_height(size)
        self.tone = "idle"
        self.set_draw_func(self.draw)

    def set_tone(self, tone: str) -> None:
        self.tone = tone
        self.queue_draw()

    def draw(self, _a, cr, w, h):
        s = min(w, h) / 64
        cr.translate((w - 64 * s) / 2, (h - 64 * s) / 2)
        cr.scale(s, s)
        r, g, b = TONE_RGB.get(self.tone, TONE_RGB["idle"])
        cr.move_to(32, 5)
        cr.line_to(54, 13)
        cr.line_to(54, 29)
        cr.curve_to(54, 44, 45, 54, 32, 59)
        cr.curve_to(19, 54, 10, 44, 10, 29)
        cr.line_to(10, 13)
        cr.close_path()
        cr.set_source_rgba(r, g, b, 0.14)
        cr.fill_preserve()
        cr.set_source_rgb(r, g, b)
        cr.set_line_width(3)
        cr.set_line_join(1)
        cr.stroke()
        cr.set_line_width(4)
        cr.set_line_cap(1)
        if self.tone == "ok":
            cr.move_to(22, 32)
            cr.line_to(29, 39)
            cr.line_to(43, 25)
            cr.stroke()
        elif self.tone in ("warn", "bad"):
            cr.move_to(32, 20)
            cr.line_to(32, 34)
            cr.stroke()
            cr.arc(32, 42, 2.4, 0, 2 * math.pi)
            cr.fill()
        else:
            cr.move_to(19, 32)
            cr.line_to(26, 32)
            cr.line_to(29, 25)
            cr.line_to(34, 39)
            cr.line_to(37, 32)
            cr.line_to(45, 32)
            cr.stroke()


class Radar(Gtk.DrawingArea):
    """The scan animation: a turning sweep over rings, a dot for each thing
    checked, and the share of the scan done as a ring around it."""

    def __init__(self, size: int = 250):
        super().__init__()
        self.set_content_width(size)
        self.set_content_height(size)
        self.running = False
        self.tone = "ok"
        self.frac: float | None = None
        self.blips: list[tuple[float, float, float]] = []
        self.t0 = time.time()
        self.angle = 0.0
        self._tick = None
        self.set_draw_func(self.draw)

    def start(self) -> None:
        self.running, self.frac, self.blips, self.tone = True, 0.0, [], "ok"
        self.t0 = time.time()
        if self._tick is None:
            self._tick = self.add_tick_callback(self._on_tick)

    def stop(self, tone: str) -> None:
        self.running, self.tone, self.frac = False, tone, 1.0
        self.queue_draw()

    def blip(self) -> None:
        if self.running and len(self.blips) < 60:
            self.blips.append((random.uniform(0, 2 * math.pi), random.uniform(0.25, 0.92), time.time()))

    def _on_tick(self, _w, _clock) -> bool:
        if self.running:
            self.angle = ((time.time() - self.t0) / 2.2) * 2 * math.pi
            self.queue_draw()
            return True
        self._tick = None
        return False

    def draw(self, _a, cr, w, h):
        cx, cy = w / 2, h / 2
        R = min(w, h) / 2 - 10
        r, g, b = TONE_RGB[self.tone]
        lr, lg, lb = TONE_RGB["line"]
        cr.set_line_width(1)
        for k in (0.25, 0.5, 0.75, 1.0):
            cr.set_source_rgba(lr, lg, lb, 0.9)
            cr.arc(cx, cy, R * k, 0, 2 * math.pi)
            cr.stroke()
        cr.set_source_rgba(lr, lg, lb, 0.6)
        cr.move_to(cx - R, cy)
        cr.line_to(cx + R, cy)
        cr.move_to(cx, cy - R)
        cr.line_to(cx, cy + R)
        cr.stroke()
        if self.running:
            a = self.angle
            steps = 36
            for i in range(steps):
                a1 = a - i * 0.035
                cr.move_to(cx, cy)
                cr.arc(cx, cy, R, a1 - 0.036, a1)
                cr.close_path()
                cr.set_source_rgba(r, g, b, 0.22 * (1 - i / steps))
                cr.fill()
            cr.set_source_rgba(r, g, b, 0.9)
            cr.set_line_width(2)
            cr.move_to(cx, cy)
            cr.line_to(cx + R * math.cos(a), cy + R * math.sin(a))
            cr.stroke()
        now = time.time()
        for ang, rad, born in self.blips:
            age = now - born
            alpha = max(0.15, 1 - age / 6) if self.running else 0.5
            cr.set_source_rgba(r, g, b, alpha)
            cr.arc(cx + R * rad * math.cos(ang), cy + R * rad * math.sin(ang), 2.6, 0, 2 * math.pi)
            cr.fill()
        if self.frac is not None:
            cr.set_line_width(4)
            cr.set_line_cap(1)
            cr.set_source_rgba(lr, lg, lb, 0.8)
            cr.arc(cx, cy, R + 6, 0, 2 * math.pi)
            cr.stroke()
            if self.frac > 0:
                cr.set_source_rgb(r, g, b)
                cr.arc(cx, cy, R + 6, -math.pi / 2, -math.pi / 2 + 2 * math.pi * min(1, self.frac))
                cr.stroke()
        cr.set_source_rgba(0.05, 0.05, 0.05, 0.9)
        cr.arc(cx, cy, 22, 0, 2 * math.pi)
        cr.fill()
        cr.set_source_rgb(r, g, b)
        cr.set_line_width(2)
        cr.arc(cx, cy, 22, 0, 2 * math.pi)
        cr.stroke()
        if not self.running and self.frac == 1.0:
            cr.set_line_width(3)
            if self.tone == "ok":
                cr.move_to(cx - 8, cy)
                cr.line_to(cx - 2, cy + 6)
                cr.line_to(cx + 9, cy - 6)
                cr.stroke()
            else:
                cr.move_to(cx, cy - 9)
                cr.line_to(cx, cy + 3)
                cr.stroke()
                cr.arc(cx, cy + 8, 1.8, 0, 2 * math.pi)
                cr.fill()


class Job:
    """A sentrix command run in the background, its progress read line by line."""

    def __init__(self, args: list[str], on_event, on_exit, on_text=None):
        self.on_event, self.on_exit, self.on_text = on_event, on_exit, on_text
        self.started = time.time()
        flags = (Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_MERGE if on_text else
                 Gio.SubprocessFlags.STDERR_PIPE | Gio.SubprocessFlags.STDOUT_SILENCE)
        launcher = Gio.SubprocessLauncher.new(flags)
        launcher.setenv("SENTRIX_PROGRESS_JSON", "1", True)
        launcher.setenv("SENTRIX_NO_PROGRESS", "1", True)
        launcher.setenv("NO_COLOR", "1", True)
        launcher.setenv("PYTHONUNBUFFERED", "1", True)  # each line as soon as it's printed, not at the end
        # its own process group (setsid) at low CPU and disk priority, so a scan
        # never slows the desktop and Cancel stops everything it started
        self.proc = launcher.spawnv(["setsid", "nice", "-n", "10", "ionice", "-c", "3", sys.executable, str(BIN), *args])
        pipe = self.proc.get_stdout_pipe() if on_text else self.proc.get_stderr_pipe()
        self.stream = Gio.DataInputStream.new(pipe)
        self.cancelled = False
        self._read()

    def _read(self):
        self.stream.read_line_async(GLib.PRIORITY_DEFAULT, None, self._on_line)

    def _on_line(self, stream, res):
        try:
            line, _n = stream.read_line_finish_utf8(res)
        except GLib.Error:
            line = None
        if line is None:
            self.proc.wait_async(None, self._on_done)
            return
        if line.startswith("{"):
            try:
                import json
                self.on_event(json.loads(line))
            except ValueError:
                pass
        elif self.on_text and line.strip():
            self.on_text(re.sub(r"\033\[[0-9;]*m", "", line.rstrip()))
        self._read()

    def _on_done(self, proc, res):
        try:
            proc.wait_finish(res)
        except GLib.Error:
            pass
        self.on_exit(self)

    def cancel(self):
        import signal
        self.cancelled = True
        try:
            os.killpg(int(self.proc.get_identifier()), signal.SIGTERM)
        except (OSError, TypeError, ValueError):
            self.proc.force_exit()


# ------------------------------------------------------------------ window
SCAN_PLANS = {
    "quick": ("Quick scan", ["updates", "packages", "network", "processes", "startup"],
              "System updates, installed pip/npm/cargo packages, network connections, running programs "
              "and start-up places. About a minute."),
    "full": ("Full scan", None,
             "Everything in the quick scan, plus every program running in memory, changed system files, kernel "
             "modules, and ClamAV on every file on every drive. Can take an hour; you can keep working."),
}
STEP_LABELS = {"updates": "System updates", "packages": "Installed pip/npm/cargo packages",
               "network": "Network connections", "processes": "Running programs", "startup": "Start-up places",
               "integrity": "System files and kernel modules", "memory": "Programs running in memory",
               "files": "Every file on every drive (ClamAV, YARA)"}
ALL_STEPS = ["updates", "packages", "network", "processes", "memory", "startup", "integrity", "files"]


def confirm(parent: Gtk.Window, message: str, detail: str, ok: str, on_yes) -> None:
    """A Cancel / OK question. Gtk.AlertDialog is GTK 4.10+; older GTK 4
    (Ubuntu 22.04 has 4.6, Debian 12 has 4.8) gets Gtk.MessageDialog."""
    if hasattr(Gtk, "AlertDialog"):
        dlg = Gtk.AlertDialog(message=message, detail=detail)
        dlg.set_buttons(["Cancel", ok])
        dlg.set_cancel_button(0)
        dlg.set_default_button(0)

        def done(d, res):
            try:
                if d.choose_finish(res) == 1:
                    on_yes()
            except GLib.Error:
                pass
        dlg.choose(parent, None, done)
        return
    dlg = Gtk.MessageDialog(transient_for=parent, modal=True, message_type=Gtk.MessageType.QUESTION,
                            buttons=Gtk.ButtonsType.NONE, text=message, secondary_text=detail)
    dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
    dlg.add_button(ok, Gtk.ResponseType.ACCEPT)

    def answered(d, response):
        d.destroy()
        if response == Gtk.ResponseType.ACCEPT:
            on_yes()
    dlg.connect("response", answered)
    dlg.present()


def choose_folder(parent: Gtk.Window, title: str, start: Path, on_path) -> None:
    """Pick a folder. Gtk.FileDialog is GTK 4.10+; older GTK 4 gets FileChooserNative."""
    if hasattr(Gtk, "FileDialog"):
        dlg = Gtk.FileDialog(title=title)
        dlg.set_initial_folder(Gio.File.new_for_path(str(start)))

        def done(d, res):
            try:
                f = d.select_folder_finish(res)
            except GLib.Error:
                return
            if f and f.get_path():
                on_path(f.get_path())
        dlg.select_folder(parent, None, done)
        return
    dlg = Gtk.FileChooserNative(title=title, transient_for=parent, action=Gtk.FileChooserAction.SELECT_FOLDER,
                                accept_label="Scan", modal=True)
    try:
        dlg.set_current_folder(Gio.File.new_for_path(str(start)))
    except (GLib.Error, TypeError):
        pass

    def answered(d, response):
        if response == Gtk.ResponseType.ACCEPT and d.get_file() and d.get_file().get_path():
            on_path(d.get_file().get_path())
        parent._chooser = None
    dlg.connect("response", answered)
    parent._chooser = dlg  # keep it alive until answered
    dlg.show()


class Window(Gtk.ApplicationWindow):
    def __init__(self, app: "App"):
        super().__init__(application=app, title="Sentrix")
        self.add_css_class("sentrix")
        self.set_default_size(1060, 760)
        self.index = Index()
        self.job: Job | None = None
        self.job_kind = ""
        self.update_job: Job | None = None
        self.report_path: Path | None = None
        self.back_to = "overview"
        self.filter = "all"
        self.admin_full = True  # full scan asks for the password so nothing is skipped

        bar = Gtk.HeaderBar()
        brand = box(False, 10)
        if MARK.exists():
            img = Gtk.Image.new_from_file(str(MARK))
            img.set_pixel_size(20)
            brand.append(img)
        brand.append(label("SENTRIX", "brand"))
        self.crumb = label("", "crumb")
        brand.append(self.crumb)
        bar.pack_start(brand)
        bar.set_title_widget(Gtk.Box())
        self.set_titlebar(bar)

        body = box(False, 0)
        side = box(True, 4, "sidebar")
        side.set_size_request(190, -1)
        side.set_hexpand(False)  # a child that expands must not widen the sidebar
        self.navs = {}
        for key, text, icon in (("overview", "Overview", "view-grid-symbolic"),
                                ("scan", "Scan", "system-search-symbolic"),
                                ("activity", "Activity", "document-open-recent-symbolic"),
                                ("settings", "Settings", "emblem-system-symbolic")):
            b = Gtk.Button()
            b.add_css_class("nav")
            inner = box(False, 10)
            inner.append(Gtk.Image.new_from_icon_name(icon))
            inner.append(label(text))
            badge = label("", "nav-badge")
            badge.set_hexpand(True)
            badge.set_xalign(1)
            inner.append(badge)
            b.set_child(inner)
            b.connect("clicked", lambda _b, k=key: self.go(k))
            side.append(b)
            self.navs[key] = (b, badge)
        side.append(Gtk.Box(vexpand=True))
        side.append(label(f"Sentrix {__version__}", "version"))
        body.append(side)

        self.stack = Gtk.Stack(hexpand=True, vexpand=True)
        self.stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self.stack.set_transition_duration(140)
        self.pages = {}
        for key in ("overview", "scan", "activity", "settings", "report"):
            holder = box(True, 0)
            self.pages[key] = holder
            self.stack.add_named(holder, key)
        body.append(self.stack)
        self.set_child(body)

        self.radar = Radar() if CAIRO else SpinnerRadar()
        self.build_scan_page()
        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", self.on_key)
        self.add_controller(keys)
        self.connect("close-request", self.on_close)

    # ------------------------------------------------------- navigation
    def go(self, page: str) -> None:
        for k, (b, _badge) in self.navs.items():
            (b.add_css_class if k == page or (page == "report" and k == self.back_to) else b.remove_css_class)("active")
        if page == "overview":
            self.build_overview()
        elif page == "activity":
            self.build_activity()
        elif page == "settings":
            self.build_settings()
        elif page == "scan" and not self.job:
            self.show_scan_choices()
        self.crumb.set_text({"overview": "/  overview", "scan": "/  scan", "activity": "/  activity",
                             "settings": "/  settings"}.get(page, self.crumb.get_text()))
        self.stack.set_visible_child_name(page)

    def on_key(self, _c, keyval, _code, state) -> bool:
        if keyval == Gdk.KEY_Escape and self.stack.get_visible_child_name() == "report":
            self.go(self.back_to)
            return True
        if keyval in (Gdk.KEY_w, Gdk.KEY_q) and state & Gdk.ModifierType.CONTROL_MASK:
            self.close()
            return True
        return False

    def on_close(self, *_):
        for j in (self.job, self.update_job):
            if j:
                j.cancel()
        return False

    def page(self, key: str, title: str | None = None, sub: str | None = None, right: Gtk.Widget | None = None) -> Gtk.Box:
        holder = self.pages[key]
        clear(holder)
        content = box(True, 18, "page")
        if title:
            head = box(False, 12)
            col = box(True, 4)
            col.append(label(title, "h1"))
            if sub:
                col.append(label(sub, "sub", wrap=True))
            col.set_hexpand(True)
            head.append(col)
            if right:
                right.set_valign(Gtk.Align.CENTER)
                head.append(right)
            content.append(head)
        holder.append(scrolled(content))
        return content

    # ------------------------------------------------------------ status
    def status(self) -> tuple[str, str, list[tuple[str, str, Path | None]]]:
        """(tone, headline, reasons) for the Overview."""
        from . import feeds
        reasons: list[tuple[str, str, Path | None]] = []
        boot = self.index.latest("boot")
        sweep = self.index.latest("sweep")
        if boot and boot["verdict"] == "alert":
            reasons.append(("bad", f"Login check: {boot['alerts'][0] if boot.get('alerts') else boot['summary']}", boot["path"]))
        if sweep and sweep["verdict"] == "alert":
            reasons.append(("bad", f"Last scan: {sweep['alerts'][0] if sweep.get('alerts') else sweep['summary']}", sweep["path"]))
        week = time.time() - 7 * 86400
        for r in self.index.rows(["clone", "install", "scan"], limit=40):
            if r["time"] >= week and r["verdict"] == "alert":
                reasons.append(("bad", f"{nice_title(r)} was unsafe ({ago(r['time'])})", r["path"]))
        age = feeds.age_days()
        if age is None:
            reasons.append(("warn", "Threat data has never been downloaded. Update it now.", None))
        elif age > 3:
            reasons.append(("warn", f"Threat data is {age:.0f} days old. Update it now.", None))
        full = next((r for r in self.index.rows(["sweep"], limit=20) if r.get("scope") == "full"), None)
        if not full:
            reasons.append(("warn", "No full scan yet. Run one to check everything already installed.", None))
        elif time.time() - full["time"] > 14 * 86400:
            reasons.append(("warn", f"Last full scan was {ago(full['time'])}.", None))
        if sweep and sweep["verdict"] == "review" and not any(t == "bad" for t, _, _ in reasons):
            what = sweep["notes"][0] if sweep.get("notes") else sweep["summary"]
            reasons.append(("warn", f"Last scan, worth a look: {what}", sweep["path"]))
        bad = [x for x in reasons if x[0] == "bad"]
        if bad:
            return "bad", f"{len(bad)} thing{'s' if len(bad) > 1 else ''} need{'s' if len(bad) == 1 else ''} your attention", reasons
        if reasons:
            return "warn", "Looks safe, with something to do", reasons
        return "ok", "Your laptop looks safe", reasons

    # ----------------------------------------------------------- overview
    def build_overview(self) -> None:
        from . import config, feeds
        c = self.page("overview")
        tone, headline, reasons = self.status()

        hero = box(False, 22, "hero", tone)
        sh = Shield(82) if CAIRO else IconShield(82)
        sh.set_tone(tone)
        sh.set_valign(Gtk.Align.START)
        hero.append(sh)
        col = box(True, 8)
        col.set_hexpand(True)
        col.append(label(headline, "h1", wrap=True))
        full = next((r for r in self.index.rows(["sweep"], limit=20) if r.get("scope") == "full"), None)
        line = (f"Last full scan {ago(full['time'])}: {verdict_words('sweep', full['verdict']).lower()}" if full
                else "No full scan yet")
        col.append(label(line, "sub"))
        for t, text, path in reasons[:4]:
            row = box(False, 10)
            row.append(dot(t))
            lab = label(text, "sub", wrap=True)
            lab.set_hexpand(True)
            row.append(lab)
            if path:
                row.append(button("Open", "link", lambda p=path: self.open_report(p, "overview")))
            col.append(row)
        hero.append(col)
        acts = box(True, 8)
        acts.set_valign(Gtk.Align.CENTER)
        busy = self.job is not None
        acts.append(button("Quick scan", "primary", lambda: self.start_sweep("quick")))
        acts.append(button("Full scan", "ghost", lambda: self.start_sweep("full")))
        acts.append(button("Scan a folder…", "ghost", self.pick_folder))
        for b in list(_children(acts)):
            b.set_sensitive(not busy)
        if busy:
            acts.append(button("Show running scan", "link", lambda: self.go("scan")))
        hero.append(acts)
        c.append(hero)
        fc = self.fix_card("overview")
        if fc:
            c.append(fc)

        grid = box(False, 14, homogeneous=True)
        # threat data
        card = box(True, 6, "card")
        card.append(label("THREAT DATA", "caps"))
        age = feeds.age_days()
        card.append(label("Never updated" if age is None else
                          f"Updated {ago(time.time() - age * 86400)}", "stat"))
        card.append(label("Known-exploited bugs (CISA), malware servers (abuse.ch), "
                          "bad IPs (IPsum), YARA malware rules", "muted", wrap=True))
        card.append(Gtk.Box(vexpand=True))
        self.update_status = label("", "muted", wrap=True)
        card.append(self.update_status)
        ub = button("Updating…" if self.update_job else "Update now", "ghost", self.start_update, "view-refresh-symbolic")
        ub.set_sensitive(self.update_job is None)
        ub.set_halign(Gtk.Align.START)
        self.update_btn = ub
        card.append(ub)
        grid.append(card)
        # last scan
        card = box(True, 6, "card")
        card.append(label("LAST SYSTEM SCAN", "caps"))
        sweep = self.index.latest("sweep")
        if sweep:
            row = box(False, 10)
            row.append(label(ago(sweep["time"]).capitalize(), "stat"))
            row.append(chip(verdict_words("sweep", sweep["verdict"]), TONE[sweep["verdict"]]))
            card.append(row)
            card.append(label(f"{nice_title(sweep)}. {sweep['summary']}", "muted", wrap=True))
            card.append(Gtk.Box(vexpand=True))
            b = button("Open report", "ghost", lambda p=sweep["path"]: self.open_report(p, "overview"))
        else:
            card.append(label("Not yet", "stat"))
            card.append(label("A scan checks what's already installed against fresh threat data.", "muted", wrap=True))
            card.append(Gtk.Box(vexpand=True))
            b = button("Run a quick scan", "ghost", lambda: self.start_sweep("quick"))
        b.set_halign(Gtk.Align.START)
        card.append(b)
        grid.append(card)
        # protection
        card = box(True, 8, "card")
        card.append(label("PROTECTION", "caps"))
        nxt = _next_timer("sentrix-sweep.timer")
        for name, on, extra in (("Clone check", config.get("clone_check"), "every git clone"),
                                ("Install check", config.get("install_check"), "npm, pip and more"),
                                ("Login check", config.get("boot_check"), "after each login"),
                                ("Weekly scan", bool(nxt), f"next {nxt}" if nxt else "timer off"),
                                ("Auto-update", config.get("auto_update"), "daily")):
            row = box(False, 10)
            row.append(dot("ok" if on else "idle"))
            row.append(label(name, "h3"))
            sp = label(extra, "muted", ellipsize=True)
            sp.set_hexpand(True)
            sp.set_xalign(1)
            row.append(sp)
            card.append(row)
        grid.append(card)
        c.append(grid)

        head = box(False, 10)
        h = label("Recent activity", "h2")
        h.set_hexpand(True)
        head.append(h)
        head.append(button("See all", "link", lambda: self.go("activity")))
        c.append(head)
        rows = self.index.rows(limit=6)
        lst = box(True, 2, "card")
        if rows:
            for r in rows:
                lst.append(self.event_row(r, "overview"))
        else:
            lst.append(label("Nothing yet. Clone a repo, install a package or run a scan.", "muted"))
        c.append(lst)

    # ----------------------------------------------------------- activity
    def event_row(self, r: dict, back: str) -> Gtk.Widget:
        tone = TONE.get(r.get("verdict"), "idle")
        b = Gtk.Button()
        b.add_css_class("event")
        row = box(False, 14)
        icon = box(False, 0, "event-icon", tone if tone != "ok" else "idle")
        icon.set_size_request(36, 36)
        icon.set_hexpand(False)
        icon.set_halign(Gtk.Align.START)
        icon.set_valign(Gtk.Align.CENTER)
        img = Gtk.Image.new_from_icon_name(KIND_ICON.get(r.get("kind"), "security-high-symbolic"))
        img.set_pixel_size(16)
        img.set_halign(Gtk.Align.CENTER)
        img.set_valign(Gtk.Align.CENTER)
        img.set_hexpand(True)
        icon.append(img)
        row.append(icon)
        col = box(True, 2)
        col.set_hexpand(True)
        col.append(label(nice_title(r), "h3", ellipsize=True))
        col.append(label(r.get("summary", ""), "muted", ellipsize=True))
        row.append(col)
        row.append(chip(verdict_words(r.get("kind", ""), r.get("verdict", "")), tone))
        when = label(ago(r["time"]), "muted")
        when.set_size_request(118, -1)
        when.set_xalign(1)
        row.append(when)
        b.set_child(row)
        b.connect("clicked", lambda *_: self.open_report(r["path"], back))
        return b

    def build_activity(self) -> None:
        filters = box(False, 8)
        for key, text in (("all", "All"), ("code", "Clones and installs"), ("scans", "Scans"), ("fixes", "Fixes"),
                          ("logins", "Login checks")):
            b = button(text, "filter", lambda k=key: self.set_filter(k))
            if key == self.filter:
                b.add_css_class("active")
            filters.append(b)
        c = self.page("activity", "Activity", "Every check Sentrix has made, newest first. Click one to see what it found.",
                      button("Run login check now", "ghost", self.run_login_check, "system-lock-screen-symbolic"))
        c.append(filters)
        kinds = {"all": None, "code": ["clone", "install"], "scans": ["sweep", "scan"], "fixes": ["fix"],
                 "logins": ["boot"]}[self.filter]
        rows = self.index.rows(kinds, limit=300)
        if not rows:
            c.append(label("Nothing here yet.", "muted"))
            return
        lst = box(True, 2)
        last = None
        for r in rows:
            d = day_label(r["time"])
            if d != last:
                lst.append(label(d, "day"))
                last = d
            lst.append(self.event_row(r, "activity"))
        c.append(lst)

    def set_filter(self, key: str) -> None:
        self.filter = key
        self.build_activity()

    # -------------------------------------------------------------- report
    def open_report(self, path: Path | None, back: str = "activity") -> None:
        if path is None or not Path(path).exists():
            path = report.latest()
        if path is None:
            self.go("overview")
            return
        self.report_path = Path(path)
        self.back_to = back
        try:
            r = report.load(self.report_path)
        except (OSError, ValueError) as e:
            r = {"kind": "scan", "title": "Can't open this report", "verdict": "review", "summary": str(e),
                 "sections": [], "time": time.time(), "head": []}
        holder = self.pages["report"]
        clear(holder)
        c = box(True, 16, "page")
        top = box(False, 10)
        top.append(button({"overview": "‹ Overview", "activity": "‹ Activity", "scan": "‹ Scan"}.get(back, "‹ Back"),
                          "link", lambda: self.go(self.back_to)))
        top.append(Gtk.Box(hexpand=True))
        top.append(button("Copy as text", "ghost", lambda: Gdk.Display.get_default().get_clipboard().set(r.get("text", "")),
                          "edit-copy-symbolic"))
        c.append(top)

        kind = r.get("kind", "")
        tone = TONE.get(r.get("verdict"), "idle")
        c.append(label(nice_title(r), "h1"))
        when = dt.datetime.fromtimestamp(r.get("time", 0)).strftime("%A %d %B %Y, %H:%M")
        meta = [when]
        cover = next((h for h in r.get("head", []) if h.startswith("Covering")), "")
        m = re.search(r"\(([^)]*)\)", cover)
        if m:
            meta.append(f"covers {m.group(1)}")
        if r.get("target"):
            meta.append(r["target"])
        c.append(label("  ·  ".join(meta), "muted", wrap=True, select=True))

        banner = box(False, 16, "hero", tone)
        sh = Shield(54) if CAIRO else IconShield(54)
        sh.set_tone(tone)
        banner.append(sh)
        col = box(True, 4)
        col.set_valign(Gtk.Align.CENTER)
        col.set_hexpand(True)
        col.append(label(verdict_words(kind, r.get("verdict", "")), "big", tone))
        col.append(label(r.get("summary", ""), "sub", wrap=True, select=True))
        banner.append(col)
        c.append(banner)

        verdict_items = next((s["items"] for s in r.get("sections", []) if s["title"] == "Verdict"), [])
        flagged = [i for i in verdict_items if i["sev"] in ("high", "warn")]
        if kind in ("clone", "install", "scan"):
            # the findings themselves, not the verdict line: what and where
            flagged = [{"sev": i["sev"], "text": i["text"] + (f"  ({i['detail'][0]})" if i.get("detail") else "")}
                       for s in r.get("sections", []) if s["title"] != "Verdict"
                       for i in s["items"] if i["sev"] in ("high", "warn")]
            seen: set = set()
            flagged = [f for f in flagged if not (f["text"] in seen or seen.add(f["text"]))][:12]
        if flagged:
            card = box(True, 10, "card")
            card.append(label("NEEDS YOUR ATTENTION", "caps"))
            for it in flagged:
                row = box(False, 10)
                d = dot("bad" if it["sev"] == "high" else "warn")
                d.set_valign(Gtk.Align.START)
                d.set_margin_top(6)
                row.append(d)
                row.append(label(it["text"], "line", wrap=True, select=True))
                card.append(row)
            c.append(card)

        if kind == "sweep" and self.report_path == (self.index.latest("sweep") or {}).get("path"):
            fc = self.fix_card("report")
            if fc:
                c.append(fc)

        sections = [s for s in r.get("sections", []) if s["title"] != "Verdict" and s["items"]]
        if sections:
            c.append(label("WHAT WAS CHECKED", "caps"))
            for sec in sections:
                c.append(self.check_row(sec))
        notes = [i["text"] for i in verdict_items if i["sev"] == "note"]
        for n in notes:
            c.append(label(n, "muted", wrap=True))
        holder.append(scrolled(c))
        self.crumb.set_text(f"/  {nice_title(r).lower()}")
        for k, (b, _badge) in self.navs.items():
            (b.add_css_class if k == back else b.remove_css_class)("active")
        self.stack.set_visible_child_name("report")

    def check_row(self, sec: dict) -> Gtk.Widget:
        items = sec["items"]
        sevs = {i["sev"] for i in items}
        tone = "bad" if "high" in sevs else "warn" if "warn" in sevs else "ok" if "ok" in sevs else "idle"
        flagged = [i for i in items if i["sev"] in ("high", "warn")]
        first = (flagged or [i for i in items if i["sev"] == "ok"] or items)[0]["text"]
        exp = Gtk.Expander()
        exp.add_css_class("check")
        head = box(False, 12)
        head.append(dot(tone))
        t = label(sec["title"], "h3")
        head.append(t)
        summary = label(first, "muted", ellipsize=True)
        summary.set_hexpand(True)
        head.append(summary)
        if flagged:
            head.append(chip(f"{len(flagged)}", tone))
        exp.set_label_widget(head)
        body = box(True, 6)
        body.set_margin_start(26)
        body.set_margin_end(8)
        body.set_margin_bottom(8)
        for it in items[:200]:
            line = box(True, 1)
            cls = {"high": "bad-text", "warn": "warn-text", "ok": "ok-text"}.get(it["sev"])
            lab = label(it["text"], "line", "mono", wrap=True, select=True)
            if cls:
                lab.add_css_class(cls)
            elif it["sev"] == "note":
                lab.add_css_class("note")
            line.append(lab)
            for d in it.get("detail", [])[:60]:
                line.append(label(d, "detail", "mono", wrap=True, select=True))
            body.append(line)
        exp.set_child(body)
        exp.set_expanded(bool(flagged))
        return exp

    # ----------------------------------------------------------------- scan
    def build_scan_page(self) -> None:
        holder = self.pages["scan"]
        self.scan_box = box(True, 18, "page")
        holder.append(scrolled(self.scan_box))

    def show_scan_choices(self) -> None:
        c = self.scan_box
        clear(c)
        c.append(label("Scan", "h1"))
        c.append(label("Check this laptop against fresh threat data. Nothing is changed or deleted; "
                       "you get a report of what was found.", "sub", wrap=True))
        opts = box(False, 14, homogeneous=True)
        for key, icon, cb in (("quick", "security-high-symbolic", lambda: self.start_sweep("quick")),
                              ("full", "system-search-symbolic", lambda: self.start_sweep("full")),
                              ("folder", "folder-open-symbolic", self.pick_folder)):
            b = Gtk.Button()
            b.add_css_class("option")
            col = box(True, 10)
            img = Gtk.Image.new_from_icon_name(icon)
            img.set_pixel_size(28)
            img.set_halign(Gtk.Align.START)
            col.append(img)
            if key == "folder":
                col.append(label("Scan a folder", "h2"))
                col.append(label("Read every file in a project or download for malware tricks: hidden code, "
                                 "install hooks, stealers, miners.", "muted", wrap=True))
            else:
                title, _parts, text = SCAN_PLANS[key]
                col.append(label(title, "h2"))
                col.append(label(text, "muted", wrap=True))
            b.set_child(col)
            b.connect("clicked", lambda *_x, f=cb: f())
            opts.append(b)
        c.append(opts)
        adm = Gtk.CheckButton(label="Full scan: use admin access (asks for your fingerprint or password) so files and "
                                    "processes only root can read are checked too")
        adm.set_active(self.admin_full)
        adm.connect("toggled", lambda w: setattr(self, "admin_full", w.get_active()))
        c.append(adm)
        sweep = self.index.latest("sweep")
        if sweep:
            row = box(False, 10)
            row.append(label(f"Last scan {ago(sweep['time'])}:", "muted"))
            row.append(chip(verdict_words("sweep", sweep["verdict"]), TONE[sweep["verdict"]]))
            row.append(button("Open report", "link", lambda p=sweep["path"]: self.open_report(p, "scan")))
            c.append(row)

    def start_sweep(self, plan: str, admin: bool | None = None) -> None:
        if self.job:
            self.go("scan")
            return
        title, parts, _text = SCAN_PLANS[plan]
        if admin is None:
            admin = self.admin_full
        args = ["sweep"] + (["--only", ",".join(parts)] if parts else ["--deep", *(["--admin"] if admin else [])])
        steps = [STEP_LABELS[s] for s in (parts or ALL_STEPS)]
        if not parts and admin:
            steps = ["Asking for admin access"] + steps
        self.run_scan(title + (" with admin access" if not parts and admin else ""), args, steps, "sweep")

    def pick_folder(self) -> None:
        if self.job:
            self.go("scan")
            return
        start = Path.home() / "Downloads" if (Path.home() / "Downloads").is_dir() else Path.home()
        choose_folder(self, "Choose a folder to scan", start, lambda p: self.run_scan(
            f"Scanning {Path(p).name}", ["scan", p, "--yes"], ["Listing files", "Reading files"], "scan"))

    def run_scan(self, title: str, args: list[str], steps: list[str], kind: str) -> None:
        self.job_kind = kind
        self.scan_title = title
        self.step_rows: list[tuple[Gtk.Box, Gtk.Widget, Gtk.Label, Gtk.Label]] = []
        c = self.scan_box
        clear(c)
        head = box(False, 12)
        col = box(True, 4)
        col.set_hexpand(True)
        self.scan_h = label(title, "h1")
        col.append(self.scan_h)
        self.scan_sub = label("Starting…", "sub")
        col.append(self.scan_sub)
        head.append(col)
        self.cancel_btn = button("Cancel", "ghost", self.cancel_scan, "process-stop-symbolic")
        self.cancel_btn.set_valign(Gtk.Align.CENTER)
        head.append(self.cancel_btn)
        c.append(head)

        mid = box(False, 36)
        left = box(True, 14)
        left.append(self.radar)
        self.scan_detail = label("", "muted", "mono", ellipsize=True, xalign=0.5)
        self.scan_detail.set_max_width_chars(36)
        left.append(self.scan_detail)
        self.bar = Gtk.ProgressBar()
        self.bar.set_visible(False)
        left.append(self.bar)
        mid.append(left)
        right = box(True, 4, "card")
        right.set_hexpand(True)
        right.set_valign(Gtk.Align.START)
        right.append(label("STEPS", "caps"))
        self.step_details: list[Gtk.Label] = []
        for s in steps:
            row = box(False, 12, "steprow")
            icon = dot("idle")
            row.append(icon)
            name = label(s, "step-pending")
            name.set_hexpand(True)
            row.append(name)
            res = label("", "muted")
            row.append(res)
            right.append(row)
            det = label("", "detail", "mono", ellipsize=True)
            det.set_margin_start(22)
            det.set_visible(False)
            right.append(det)
            self.step_rows.append((row, icon, name, res))
            self.step_details.append(det)
        self.result_box = box(True, 12)
        right.append(self.result_box)
        rcol = box(True, 14)
        rcol.set_hexpand(True)
        rcol.append(right)
        feed_card = box(True, 4, "card")
        feed_card.append(label("LIVE: WHAT'S BEING CHECKED", "caps"))
        self.feed = box(True, 2)
        feed_card.append(self.feed)
        self.feed_card = feed_card
        self.feed_last = ("", 0.0)
        rcol.append(feed_card)
        mid.append(rcol)
        c.append(mid)

        self.radar.start()
        self.scan_started = time.time()
        self.steps_total = len(steps)
        self.steps_done = 0
        self.current = -1
        self.problems = 0
        GLib.timeout_add(500, self._tick_elapsed)
        try:
            self.job = Job(args, self.on_scan_event, self.on_scan_exit)
        except GLib.Error as e:
            self.job = None
            self.scan_sub.set_text(f"Couldn't start the scan: {e.message}")
            self.radar.stop("bad")
            return
        self.navs["scan"][1].set_text("running")
        self.go("scan")

    def _tick_elapsed(self) -> bool:
        if not self.job:
            return False
        secs = int(time.time() - self.scan_started)
        step = (f"step {min(max(self.current, 0) + 1, self.steps_total)} of {self.steps_total}"
                if self.job_kind == "sweep" else "")
        self.scan_sub.set_text("  ·  ".join(x for x in (step, f"{secs // 60}:{secs % 60:02d}") if x))
        return True

    def _step_index(self, lbl: str) -> int:
        m = re.match(r"\[(\d+)/(\d+)\]", lbl)
        if m:
            offset = 1 if self.step_rows and self.step_rows[0][2].get_text() == "Asking for admin access" else 0
            return int(m.group(1)) - 1 + offset
        for i, (_r, _i, name, _res) in enumerate(self.step_rows):
            if lbl.startswith(name.get_text()):
                return i
        return -1

    def _set_step(self, i: int, state: str, result: str = "") -> None:
        if not 0 <= i < len(self.step_rows):
            return
        row, icon, name, res = self.step_rows[i]
        for cls in ("step-pending", "step-run", "step-done"):
            name.remove_css_class(cls)
        name.add_css_class({"run": "step-run", "done": "step-done"}.get(state, "step-pending"))
        for cls in ("ok", "warn", "bad", "idle"):
            icon.remove_css_class(cls)
        if state == "run":
            sp = Gtk.Spinner(spinning=True)
            sp.set_size_request(12, 12)
            row.insert_child_after(sp, icon)
            row.remove(icon)
            self.step_rows[i] = (row, sp, name, res)
            res.set_text("checking…")
            return
        tone = ("bad" if "PROBLEM" in result else
                "warn" if "worth" in result or "fail" in result or "declined" in result else "ok")
        if isinstance(icon, Gtk.Spinner):
            d = dot(tone)
            row.insert_child_after(d, icon)
            row.remove(icon)
            self.step_rows[i] = (row, d, name, res)
        else:
            icon.add_css_class(tone)
        res.set_text({"bad": "problem found", "warn": "worth a look", "ok": "ok"}[tone])
        for cls in ("ok-text", "warn-text", "bad-text"):
            res.remove_css_class(cls)
        res.add_css_class(f"{tone}-text")
        if tone == "bad":
            self.problems += 1
            self.radar.tone = "bad"
        elif tone == "warn" and self.radar.tone == "ok":
            self.radar.tone = "warn"

    def _feed(self, text: str, force: bool = False) -> None:
        """Newest first, the last few things checked (file-by-file lines are thinned out)."""
        text = text.strip()
        now = time.time()
        if not text or text == self.feed_last[0] or (not force and now - self.feed_last[1] < 0.35):
            return
        self.feed_last = (text, now)
        lab = label(text, "detail", "mono", ellipsize=True)
        self.feed.prepend(lab)
        kids = list(_children(self.feed))
        for k in kids[8:]:
            self.feed.remove(k)
        for n, k in enumerate(kids[:8]):
            k.set_opacity(1.0 - n * 0.1)

    def on_scan_event(self, e: dict) -> None:
        ev, lbl = e.get("ev"), e.get("label", "")
        i = self._step_index(lbl)
        details = getattr(self, "step_details", [])
        if ev == "start" and i >= 0:
            self.current = i
            self._set_step(i, "run")
            self._feed("started: " + re.sub(r"^\[\d+/\d+\] ", "", lbl), force=True)
        elif ev == "done" and i >= 0:
            self._set_step(i, "done", e.get("text", ""))
            if i < len(details):
                details[i].set_visible(False)
            self._feed(re.sub(r"^\[\d+/\d+\] ", "", e.get("text", "")) + f"  ({e.get('secs', 0)} s)", force=True)
        if e.get("detail") and 0 <= i < len(details) and ev != "done":
            details[i].set_text(e["detail"])
            details[i].set_visible(True)
        if e.get("detail") and ev != "done":
            self._feed(e["detail"])
            self.steps_done = max(self.steps_done, i + 1)
            if self.job_kind == "sweep":
                self.radar.frac = self.steps_done / max(1, self.steps_total)
        if e.get("detail"):
            self.scan_detail.set_text(e["detail"])
            self.radar.blip()
        if self.job_kind == "scan" and e.get("total"):
            self.bar.set_visible(True)
            frac = (e.get("count") or 0) / max(1, e["total"])
            self.bar.set_fraction(frac)
            self.radar.frac = 0.1 + 0.9 * frac

    def on_scan_exit(self, job: Job) -> None:
        self.job = None
        self.navs["scan"][1].set_text("")
        self.cancel_btn.set_visible(False)
        self.scan_detail.set_text("")
        self.bar.set_visible(False)
        if job.cancelled:
            self.radar.stop("idle")
            self.scan_h.set_text(f"{self.scan_title}: stopped")
            self.scan_sub.set_text("Cancelled. Nothing was saved.")
            self._result_buttons(None)
            return
        latest = self.index.latest(self.job_kind)
        fresh = latest if latest and latest["time"] >= job.started - 2 else None
        if not fresh:
            self.radar.stop("warn")
            self.scan_h.set_text(f"{self.scan_title}: didn't finish")
            self.scan_sub.set_text("The scan stopped without a report. Try `sentrix sweep` in a terminal to see why.")
            self._result_buttons(None)
            return
        tone = TONE.get(fresh["verdict"], "ok")
        self.radar.stop(tone)
        for i, (_r, icon, _n, _res) in enumerate(self.step_rows):
            if isinstance(icon, Gtk.Spinner):
                self._set_step(i, "done", "ok")
        secs = int(time.time() - self.scan_started)
        self.scan_h.set_text(f"{verdict_words(fresh['kind'], fresh['verdict'])}")
        self.scan_sub.set_text(f"{self.scan_title} finished in {secs // 60}:{secs % 60:02d}")
        lab = label(fresh["summary"], "sub", wrap=True)
        self.result_box.append(Gtk.Separator())
        self.result_box.append(lab)
        self._result_buttons(fresh["path"])
        self.index.cache.pop(fresh["path"], None)

    def _result_buttons(self, path: Path | None) -> None:
        row = box(False, 10)
        if path:
            row.append(button("Open report", "primary", lambda: self.open_report(path, "scan")))
        row.append(button("Scan again", "ghost", self.show_scan_choices))
        self.result_box.append(row)

    def cancel_scan(self) -> None:
        if self.job:
            self.job.cancel()

    # ----------------------------------------------------------------- fix
    def fix_card(self, back: str) -> Gtk.Widget | None:
        pkgs = vulnerable()
        if not pkgs:
            return None
        from . import fix
        groups = fix.plan(pkgs)
        crit = sum(1 for p in pkgs if p.get("severity") == "critical" or p.get("exploited"))
        card = box(True, 10, "card")
        head = box(False, 10)
        h = label("Security bugs in installed packages", "h2")
        h.set_hexpand(True)
        head.append(h)
        if crit:
            head.append(chip(f"{crit} critical", "bad"))
        head.append(chip(f"{len(pkgs)} package{'s' if len(pkgs) != 1 else ''}", "warn"))
        card.append(head)
        card.append(label("Not malware: bugs attackers can use. Fix backs up each project, updates it (forcing the "
                          "fixed version where a parent package holds it back), checks the project still builds and "
                          "passes its tests, and undoes any change that breaks it.", "muted", wrap=True))
        for g in groups[:6]:
            row = box(False, 10)
            worst = "bad" if any(p.get("severity") == "critical" or p.get("exploited") for p in g["pkgs"]) else "warn"
            row.append(dot(worst))
            row.append(label(g["place"], "h3"))
            names = ", ".join(sorted({f"{p['name']} {p['version']}" for p in g["pkgs"]}))
            lab = label(names, "muted", ellipsize=True)
            lab.set_hexpand(True)
            row.append(lab)
            card.append(row)
        if len(groups) > 6:
            card.append(label(f"and {len(groups) - 6} more place(s)", "muted"))
        force = Gtk.CheckButton(label="Also allow npm updates to a new major version (can break a project; run its tests after)")
        force.add_css_class("muted")
        card.append(force)
        acts = box(False, 10)
        b = button("Fix now", "primary", lambda: self.run_fix(force.get_active()))
        b.set_sensitive(self.job is None)
        acts.append(b)
        if self.job is not None:
            acts.append(label("Wait for the running scan to finish.", "muted"))
        card.append(acts)
        return card

    def run_fix(self, force: bool) -> None:
        if self.job:
            self.go("scan")
            return
        self.job_kind = "fix"
        self.scan_title = "Fixing security bugs"
        self.step_rows = []
        c = self.scan_box
        clear(c)
        head = box(False, 12)
        col = box(True, 4)
        col.set_hexpand(True)
        self.scan_h = label(self.scan_title, "h1")
        col.append(self.scan_h)
        self.scan_sub = label("Looking up every installed package again…", "sub")
        col.append(self.scan_sub)
        head.append(col)
        self.cancel_btn = button("Stop", "ghost", self.cancel_scan, "process-stop-symbolic")
        self.cancel_btn.set_valign(Gtk.Align.CENTER)
        head.append(self.cancel_btn)
        c.append(head)
        mid = box(False, 36)
        left = box(True, 14)
        left.append(self.radar)
        self.scan_detail = label("", "muted", "mono", ellipsize=True, xalign=0.5)
        self.scan_detail.set_max_width_chars(36)
        left.append(self.scan_detail)
        self.bar = Gtk.ProgressBar()
        self.bar.set_visible(False)
        left.append(self.bar)
        mid.append(left)
        right = box(True, 4, "card")
        right.set_hexpand(True)
        right.set_valign(Gtk.Align.START)
        right.append(label("WHAT'S HAPPENING", "caps"))
        self.log = box(True, 3)
        # the log scrolls inside its own box; the header, radar and Stop stay put
        self.log_scroll = Gtk.ScrolledWindow(vexpand=True, hexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        self.log_scroll.set_propagate_natural_height(False)
        self.log_scroll.set_min_content_height(260)
        self.log_scroll.set_child(self.log)
        self.log_follow = True
        adj = self.log_scroll.get_vadjustment()
        adj.connect("value-changed", lambda a: setattr(
            self, "log_follow", a.get_upper() - a.get_page_size() - a.get_value() < 60))
        adj.connect("changed", lambda a: self.log_follow and a.set_value(a.get_upper() - a.get_page_size()))
        right.append(self.log_scroll)
        self.result_box = box(True, 12)
        right.append(self.result_box)
        right.set_valign(Gtk.Align.FILL)
        right.set_vexpand(True)
        mid.set_vexpand(True)
        mid.append(right)
        c.append(mid)
        c.set_vexpand(True)
        self.radar.start()
        self.scan_started = time.time()
        self.steps_total, self.steps_done, self.problems = 1, 0, 0
        self.fix_lines: list[str] = []
        self.step_details = []
        GLib.timeout_add(500, self._tick_elapsed)

        def on_text(line: str) -> None:
            self.fix_lines.append(line)
            t = line.strip()
            if not t or t.startswith(("Run these", "Each update", "--force")):
                return
            cls = ("bad-text" if re.search(r"failed|Couldn't fix|dangerous|stopped", t) else
                   "warn-text" if re.search(r"breaks the project|broke the project|undid|skipped|Still open|waiting|"
                                            r"held back|need a new major", t, re.I) else
                   "ok-text" if re.search(r": done|Fixed \d|Nothing left|kept override|still works|put back", t) else None)
            lab = label(t, "line", "mono", wrap=True, select=True)
            if cls:
                lab.add_css_class(cls)
            self.log.append(lab)
            self.radar.blip()

        step_lines: dict[str, Gtk.Box] = {}

        def on_event(e: dict) -> None:
            ev, lbl = e.get("ev"), e.get("label", "")
            if ev == "start":
                self.scan_sub.set_text(lbl)
                row = box(False, 10)
                sp = Gtk.Spinner(spinning=True)
                sp.set_valign(Gtk.Align.START)
                sp.set_margin_top(3)
                row.append(sp)
                lab = label(lbl + "…", "line", wrap=True)
                lab.set_hexpand(True)
                row.append(lab)
                det = label("", "detail", "mono", ellipsize=True)
                det.set_margin_start(26)
                wrap = box(True, 1)
                wrap.append(row)
                wrap.append(det)
                self.log.append(wrap)
                step_lines[lbl] = wrap
            elif ev == "done" and lbl in step_lines:
                wrap = step_lines.pop(lbl)
                row = wrap.get_first_child()
                sp, lab = row.get_first_child(), row.get_last_child()
                tone = "bad" if e.get("failed") else "ok"
                d = dot(tone)
                d.set_valign(Gtk.Align.START)
                d.set_margin_top(6)
                row.insert_child_after(d, sp)
                row.remove(sp)
                lab.set_text(f"{e.get('text') or lbl}  ({e.get('secs', 0)} s)")
                wrap.get_last_child().set_text("")
            if e.get("detail"):
                self.scan_detail.set_text(e["detail"])
                if lbl in step_lines:
                    step_lines[lbl].get_last_child().set_text(e["detail"])
                self.radar.blip()

        try:
            self.job = Job(["fix", "--yes", *(["--force"] if force else [])], on_event, self.on_fix_exit, on_text)
        except GLib.Error as e:
            self.job = None
            self.scan_sub.set_text(f"Couldn't start: {e.message}")
            self.radar.stop("bad")
            return
        self.navs["scan"][1].set_text("fixing")
        self.go("scan")

    def on_fix_exit(self, job: Job) -> None:
        self.job = None
        self.navs["scan"][1].set_text("")
        self.cancel_btn.set_visible(False)
        self.scan_detail.set_text("")
        left = vulnerable()
        fixed = next((l for l in self.fix_lines if l.strip().startswith("Fixed ")), "")
        secs = int(time.time() - self.scan_started)
        if job.cancelled:
            self.radar.stop("idle")
            self.scan_h.set_text("Fixing stopped")
            self.scan_sub.set_text("Updates that already ran stay in place.")
        elif not left:
            self.radar.stop("ok")
            self.scan_h.set_text("All fixed")
            self.scan_sub.set_text(f"No installed package has a known security bug now. ({secs // 60}:{secs % 60:02d})")
        else:
            self.radar.stop("warn")
            self.scan_h.set_text(fixed.strip() or "Fixed what could be fixed")
            self.scan_sub.set_text(f"{len(left)} package(s) still have known bugs: they need a major-version update, "
                                   "or no fixed version exists yet. Details are in the log.")
        self.result_box.append(Gtk.Separator())
        self.result_box.append(label("Run each project's tests now: an update can change how a package works.",
                                     "muted", wrap=True))
        row = box(False, 10)
        row.append(button("Back to overview", "primary", lambda: self.go("overview")))
        row.append(button("Copy log", "ghost", lambda: Gdk.Display.get_default().get_clipboard().set("\n".join(self.fix_lines))))
        if not job.cancelled:
            row.append(button("Undo this fix", "ghost", self.undo_fix, "edit-undo-symbolic"))
        self.result_box.append(row)

    def undo_fix(self) -> None:
        if self.job:
            return
        def done():
            self.scan_h.set_text("Undoing the last fix")
            self.scan_sub.set_text("Restoring backups and reinstalling…")
            self.radar.start()
            self.cancel_btn.set_visible(False)

            def on_text(line):
                self.log.append(label(line.strip(), "line", "mono", wrap=True))

            def on_exit(job):
                self.job = None
                self.radar.stop("ok")
                self.scan_h.set_text("The last fix is undone")
                self.scan_sub.set_text("The projects are back as they were before it.")

            self.job = Job(["fix", "--undo"], lambda e: None, on_exit, on_text)

        confirm(self, "Undo the last fix?",
                "Puts back each project's package.json and lockfiles from the backup taken before the fix, and "
                "reinstalls its packages. The security bugs come back with them.", "Undo", done)

    # ------------------------------------------------------------ settings
    def build_settings(self) -> None:
        from . import config
        c = self.page("settings", "Settings", f"Saved in {config.FILE}. Changes apply the next time a check runs.")

        # Sentrix itself
        card = box(True, 10, "card")
        head = box(False, 12)
        col = box(True, 2)
        col.set_hexpand(True)
        col.append(label(f"Sentrix {__version__}", "h2"))
        self.app_status = label("Updates itself daily from GitHub releases (checked by SHA-256)." if config.get("auto_update")
                                else "Automatic updates are off.", "muted", wrap=True)
        col.append(self.app_status)
        head.append(col)
        self.check_btn = button("Check for updates", "ghost", self.check_updates, "view-refresh-symbolic")
        self.check_btn.set_valign(Gtk.Align.CENTER)
        head.append(self.check_btn)
        card.append(head)
        row = box(False, 10)
        row.append(button("Run login check now", "ghost", self.run_login_check, "system-lock-screen-symbolic"))
        row.append(button("Open settings file", "ghost", lambda: Gio.AppInfo.launch_default_for_uri(
            config.FILE.as_uri(), None) if config.FILE.exists() else None, "document-edit-symbolic"))
        card.append(row)
        c.append(card)

        problems = config.problems()
        for pr in problems:
            c.append(label(f"! {pr}; the default is used", "bad-text", wrap=True))

        for section, name, default, help_ in config.SETTINGS:
            if name is None:
                c.append(label(section.upper(), "caps"))
                card = box(True, 0, "card")
                c.append(card)
                continue
            card.append(self.setting_row(name, default, help_))
            sep = Gtk.Separator()
            sep.set_margin_top(10)
            sep.set_margin_bottom(10)
            card.append(sep)
        for cardw in [w for w in _children(c) if isinstance(w, Gtk.Box) and w.has_css_class("card")]:
            last = cardw.get_last_child()
            if isinstance(last, Gtk.Separator):
                cardw.remove(last)

        c.append(label("REMOVE", "caps"))
        card = box(False, 12, "card")
        col = box(True, 2)
        col.set_hexpand(True)
        col.append(label("Uninstall Sentrix", "h3"))
        col.append(label("Removes the command, hooks, shell wrappers, timers and this app. Your reports and "
                         "settings are kept.", "muted", wrap=True))
        card.append(col)
        b = button("Uninstall…", "ghost", self.uninstall)
        b.set_valign(Gtk.Align.CENTER)
        card.append(b)
        c.append(card)

    def setting_row(self, name: str, default, help_: str) -> Gtk.Widget:
        from . import config
        value = config.get(name)
        row = box(False, 16)
        col = box(True, 3)
        col.set_hexpand(True)
        col.append(label(name.replace("_", " ").capitalize(), "h3"))
        text = " ".join(help_.split("\n"))
        col.append(label(text, "muted", wrap=True))
        row.append(col)
        status = label("", "muted")

        def save(v):
            try:
                config.set_value(name, v)
                if name == "sweep_every":
                    config.apply_schedule()
                status.set_text("saved")
                status.remove_css_class("bad-text")
                status.add_css_class("ok-text")
            except OSError as e:
                status.set_text(f"couldn't save: {e}")
                status.add_css_class("bad-text")
            GLib.timeout_add(1800, lambda: (status.set_text(""), False)[1])

        if isinstance(default, bool):
            w = Gtk.Switch(active=bool(value), valign=Gtk.Align.CENTER)
            w.connect("notify::active", lambda sw, _p: save(sw.get_active()))
        elif name == "ask_on":
            w = Gtk.DropDown.new_from_strings(["danger", "review"])
            w.set_selected(0 if value == "danger" else 1)
            w.connect("notify::selected", lambda d, _p: save(["danger", "review"][d.get_selected()]))
        elif name == "sweep_every":
            opts = ["daily", "weekly", "every 15 days", "monthly"]
            if value not in opts:
                opts.append(str(value))
            w = Gtk.DropDown.new_from_strings(opts)
            w.set_selected(opts.index(value) if value in opts else 1)
            w.connect("notify::selected", lambda d, _p: save(opts[d.get_selected()]))
        elif name == "quiet_hours":
            w = box(False, 6)
            on = Gtk.Switch(active=bool(value), valign=Gtk.Align.CENTER)
            a = Gtk.SpinButton.new_with_range(0, 23, 1)
            b = Gtk.SpinButton.new_with_range(0, 24, 1)
            a.set_value(value[0] if value else 3)
            b.set_value(value[1] if value else 8)

            def push(*_):
                a.set_sensitive(on.get_active())
                b.set_sensitive(on.get_active())
                save([int(a.get_value()), int(b.get_value())] if on.get_active() else [])
            for x in (a, label("to", "muted"), b, on):
                w.append(x)
            a.set_sensitive(bool(value))
            b.set_sensitive(bool(value))
            on.connect("notify::active", push)
            a.connect("value-changed", push)
            b.connect("value-changed", push)
        elif isinstance(default, int):
            w = Gtk.SpinButton.new_with_range(5, 3600, 5)
            w.set_value(value)
            w.connect("value-changed", lambda sp: save(int(sp.get_value())))
        elif isinstance(default, list):
            w = Gtk.Entry(text=", ".join(str(x) for x in value), placeholder_text="comma-separated")
            w.set_width_chars(26)
            w.connect("activate", lambda e: save([x.strip() for x in e.get_text().split(",") if x.strip()]))
            focus = Gtk.EventControllerFocus()
            focus.connect("leave", lambda _c: save([x.strip() for x in w.get_text().split(",") if x.strip()]))
            w.add_controller(focus)
        else:
            w = Gtk.Entry(text=str(value))
            w.connect("activate", lambda e: save(e.get_text()))
        w.set_valign(Gtk.Align.CENTER)
        row.append(status)
        row.append(w)
        return row

    def check_updates(self) -> None:
        if self.update_job:
            return
        self.check_btn.set_sensitive(False)
        self.app_status.set_text("Checking GitHub for a new release…")
        lines: list[str] = []

        def on_exit(job):
            self.update_job = None
            self.check_btn.set_sensitive(True)
            msg = next((l for l in reversed(lines) if "sentrix" in l.lower() or "update" in l.lower()), "")
            self.app_status.set_text(msg or ("Stopped." if job.cancelled else "Threat data refreshed; no news."))

        try:
            self.update_job = Job(["update"], lambda e: None, on_exit, lambda l: lines.append(l.strip()))
        except GLib.Error as e:
            self.app_status.set_text(f"Couldn't start: {e.message}")
            self.check_btn.set_sensitive(True)

    def run_login_check(self) -> None:
        if getattr(self, "boot_job", None):
            return
        started = time.time()

        def on_exit(job):
            self.boot_job = None
            latest = self.index.latest("boot")
            if latest and latest["time"] >= started - 2:
                self.open_report(latest["path"], self.stack.get_visible_child_name()
                                 if self.stack.get_visible_child_name() in ("overview", "activity", "settings") else "activity")

        try:
            self.boot_job = Job(["boot"], lambda e: None, on_exit)
        except GLib.Error:
            self.boot_job = None

    def uninstall(self) -> None:
        def done():
            subprocess.run(["bash", str(ROOT / "uninstall.sh")], capture_output=True, timeout=120)
            self.close()

        confirm(self, "Uninstall Sentrix?",
                "This removes the command, the git clone hook, the npm/pip install checks, the timers and this app. "
                "Reports and settings stay in your home folder.", "Uninstall", done)

    # -------------------------------------------------------- threat data
    def start_update(self) -> None:
        if self.update_job:
            return
        self.update_btn.set_sensitive(False)
        self.update_status.set_text("Downloading threat data…")

        def on_event(e):
            if e.get("ev") == "start":
                self.update_status.set_text(e.get("label", "") + "…")

        def on_exit(job):
            self.update_job = None
            if self.stack.get_visible_child_name() == "overview":
                self.build_overview()
                self.update_status.set_text("Cancelled." if job.cancelled else "Threat data is up to date.")

        try:
            self.update_job = Job(["update", "--feeds-only"], on_event, on_exit)
        except GLib.Error as e:
            self.update_status.set_text(f"Couldn't start: {e.message}")
            self.update_btn.set_sensitive(True)


def vulnerable() -> list[dict]:
    """Packages with known security bugs, from the last scan (sweep writes vulns.json)."""
    import json
    try:
        return json.loads((report.STATE / "vulns.json").read_text()).get("packages", [])
    except (OSError, ValueError):
        return []


def _children(b: Gtk.Widget):
    c = b.get_first_child()
    while c is not None:
        yield c
        c = c.get_next_sibling()


def _next_timer(unit: str) -> str:
    try:
        out = subprocess.run(["systemctl", "--user", "show", unit, "-p", "NextElapseUSecRealtime", "--value"],
                             capture_output=True, text=True, timeout=3).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if not out or out == "n/a":
        return ""
    parts = out.split()
    try:
        d = dt.datetime.strptime(" ".join(parts[1:3]), "%Y-%m-%d %H:%M:%S")
        return d.strftime("%a %d %b")
    except (ValueError, IndexError):
        return out


class App(Gtk.Application):
    def __init__(self, path: Path | None = None, home: bool = False):
        super().__init__(application_id=report.APP_ID, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.pending, self.home = path, home
        act = Gio.SimpleAction.new("open", GLib.VariantType.new("s"))
        act.connect("activate", lambda _a, p: self.show(Path(p.get_string())))
        self.add_action(act)
        self.connect("activate", lambda *_: self.show(self.pending, home=self.pending is None))
        self.connect("startup", self.on_startup)

    def on_startup(self, *_):
        settings = Gtk.Settings.get_default()
        if settings:
            settings.set_property("gtk-application-prefer-dark-theme", True)
        css = Gtk.CssProvider()
        if hasattr(css, "load_from_string"):  # GTK 4.12+
            css.load_from_string(CSS)
        else:  # older GTK 4: the binding takes bytes, with or without a length
            try:
                css.load_from_data(CSS.encode())
            except TypeError:
                css.load_from_data(CSS.encode(), -1)
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css,
                                                  Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

    def window(self) -> Window:
        for w in self.get_windows():
            if isinstance(w, Window):
                return w
        w = Window(self)
        w.connect("close-request", lambda *_: (GLib.idle_add(self.quit), False)[1])
        return w

    def show(self, path: Path | None, home: bool = False) -> None:
        w = self.window()
        if home or path is None:
            w.go("overview")
        else:
            w.open_report(path, "activity")
        w.present()


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    path = Path(args[0]).expanduser().resolve() if args else None
    home = "--home" in argv
    app = App(path, home)
    if "--gapplication-service" in argv:
        return app.run([argv[0], "--gapplication-service"])
    app.register(None)
    if app.get_is_remote():  # Sentrix is already open: show it there
        if path:
            app.activate_action("open", GLib.Variant("s", str(path)))
        else:
            app.activate()
        return 0
    return app.run([argv[0]])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
