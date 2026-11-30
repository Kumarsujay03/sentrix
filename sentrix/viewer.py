"""The report window (GTK 4).

Opened by `sentrix report`, or by GNOME when a Sentrix notification is
clicked: the notification names this app (APP_ID) and an action, and GNOME
starts `sentrix viewer --gapplication-service` through D-Bus activation to
run it. The process quits as soon as its last window closes, so nothing
waits in the background.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, Gio, GLib, Gtk  # noqa: E402

from . import report  # noqa: E402

CYAN, RED, AMBER, TEAL = "#22d3ee", "#ff5c6c", "#ffb547", "#5eead4"


def _brackets(colour: str) -> str:
    g = f"linear-gradient({colour}, {colour})"
    return f"""
  background-image: {g}, {g}, {g}, {g}, {g}, {g}, {g}, {g};
  background-repeat: no-repeat;
  background-size: 18px 2px, 2px 18px, 18px 2px, 2px 18px, 18px 2px, 2px 18px, 18px 2px, 2px 18px;
  background-position: left top, left top, right top, right top, left bottom, left bottom, right bottom, right bottom;"""


CSS = f"""
window.sentrix, window.sentrix .body {{ background-color: #040b0b; color: #cde4e6; }}
window.sentrix * {{ font-family: "Ubuntu Sans Mono", "JetBrains Mono", "DejaVu Sans Mono", monospace; }}
window.sentrix headerbar {{
  background: #061110; color: {CYAN}; box-shadow: none; min-height: 40px;
  border-bottom: 1px solid alpha({CYAN}, 0.35);
}}
window.sentrix headerbar .brand {{ font-weight: bold; letter-spacing: 3px; font-size: 10.5pt; }}
window.sentrix headerbar windowcontrols button {{ color: {CYAN}; }}
.hero, .panel {{
  background-color: #071413; border: 1px solid alpha({CYAN}, 0.16); border-radius: 0;
  padding: 14px 18px; {_brackets(CYAN)}
}}
.hero.alert {{ border-color: alpha({RED}, 0.35); {_brackets(RED)} }}
.hero.review {{ border-color: alpha({AMBER}, 0.3); {_brackets(AMBER)} }}
.kind {{ color: {CYAN}; font-weight: bold; font-size: 14pt; letter-spacing: 3px; }}
.when, .dim {{ color: #6a8b8e; }}
.summary {{ font-size: 11.5pt; color: #e4f4f5; }}
.verdict {{ font-weight: bold; font-size: 11pt; letter-spacing: 3px; padding: 3px 12px; border: 1px solid; }}
.verdict.alert {{ color: {RED}; border-color: {RED}; background-color: alpha({RED}, 0.10); }}
.verdict.review {{ color: {AMBER}; border-color: {AMBER}; background-color: alpha({AMBER}, 0.08); }}
.verdict.clear {{ color: {TEAL}; border-color: alpha({TEAL}, 0.7); background-color: alpha({TEAL}, 0.06); }}
.sec-title {{ color: {CYAN}; font-weight: bold; font-size: 9.5pt; letter-spacing: 2px; }}
.count {{ font-size: 8.5pt; padding: 0 6px; border: 1px solid alpha({CYAN}, 0.3); color: #8fb7ba; }}
.count.high {{ color: {RED}; border-color: alpha({RED}, 0.6); }}
.count.warn {{ color: {AMBER}; border-color: alpha({AMBER}, 0.6); }}
.hairline {{ background-color: alpha({CYAN}, 0.22); min-height: 1px; }}
.tag {{ font-size: 8pt; font-weight: bold; padding: 1px 0; border: 1px solid transparent; min-width: 44px; }}
.tag.high {{ color: {RED}; border-color: alpha({RED}, 0.6); background-color: alpha({RED}, 0.08); }}
.tag.warn {{ color: {AMBER}; border-color: alpha({AMBER}, 0.55); background-color: alpha({AMBER}, 0.07); }}
.tag.ok {{ color: {TEAL}; border-color: alpha({TEAL}, 0.35); }}
.tag.note, .tag.info {{ color: #4f6e71; }}
.text.high {{ color: #ffc9ce; }}
.text.warn {{ color: #ffe1ad; }}
.text.ok {{ color: #bdf3ea; }}
.text.note, .detail {{ color: #7b9a9d; }}
.detail {{ font-size: 9.5pt; }}
.footer {{ background-color: #061110; border-top: 1px solid alpha({CYAN}, 0.3); padding: 8px 12px; }}
window.sentrix button {{
  background: transparent; color: #a6cfd2; border: 1px solid alpha({CYAN}, 0.28);
  border-radius: 0; box-shadow: none; padding: 4px 12px; min-height: 0;
}}
window.sentrix button:hover {{ background-color: alpha({CYAN}, 0.10); color: #e6fbfc; }}
window.sentrix button:disabled {{ color: #34494b; border-color: alpha({CYAN}, 0.1); }}
window.sentrix button.close {{
  color: {CYAN}; border-color: alpha({CYAN}, 0.7); background-color: alpha({CYAN}, 0.10);
  font-weight: bold; letter-spacing: 3px; padding: 6px 26px;
}}
window.sentrix button.close:hover {{ background-color: alpha({CYAN}, 0.22); }}
window.sentrix scrollbar slider {{ background-color: alpha({CYAN}, 0.35); border-radius: 0; min-width: 4px; }}
window.sentrix scrollbar {{ background: transparent; border: none; }}
"""

TAG = {"high": "HIGH", "warn": "WARN", "ok": "OK", "note": "··", "info": ""}
VERDICT = {"alert": "CHECK THIS", "review": "REVIEW", "clear": "ALL CLEAR"}
SCAN_VERDICT = {"alert": "DANGER", "review": "REVIEW", "clear": "CLEAN"}


def _label(text: str, *classes: str, wrap: bool = True, select: bool = False) -> Gtk.Label:
    lab = Gtk.Label(label=text, xalign=0, wrap=wrap, selectable=select)
    if wrap:
        lab.set_wrap_mode(2)  # Pango.WrapMode.WORD_CHAR
    for c in classes:
        lab.add_css_class(c)
    return lab


def _worst(items: list[dict]) -> str:
    sevs = {i["sev"] for i in items}
    return next((s for s in ("high", "warn") if s in sevs), "")


class Window(Gtk.ApplicationWindow):
    def __init__(self, app: "App", path: Path | None):
        super().__init__(application=app, title="Sentrix report")
        self.add_css_class("sentrix")
        self.set_default_size(820, 760)
        self.path = path
        self.rep: dict | None = None

        bar = Gtk.HeaderBar()
        self.brand = _label("SENTRIX", "brand", wrap=False)
        bar.set_title_widget(self.brand)
        self.set_titlebar(bar)

        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        outer.add_css_class("body")
        self.scroller = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        outer.append(self.scroller)

        foot = Gtk.Box(spacing=8)
        foot.add_css_class("footer")
        self.older = Gtk.Button(label="◂ older")
        self.newer = Gtk.Button(label="newer ▸")
        self.older.connect("clicked", lambda *_: self.step(+1))
        self.newer.connect("clicked", lambda *_: self.step(-1))
        self.pos = _label("", "dim", wrap=False)
        copy = Gtk.Button(label="copy text")
        copy.connect("clicked", self.copy)
        close = Gtk.Button(label="CLOSE")
        close.add_css_class("close")
        close.connect("clicked", lambda *_: self.close())
        for w in (self.older, self.newer, self.pos):
            foot.append(w)
        foot.append(Gtk.Box(hexpand=True))
        foot.append(copy)
        foot.append(close)
        outer.append(foot)
        self.set_child(outer)
        self.set_default_widget(close)

        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", self.on_key)
        self.add_controller(keys)
        self.load(path)
        close.grab_focus()

    # ------------------------------------------------------------ content
    def load(self, path: Path | None) -> None:
        self.path = path
        try:
            self.rep = report.load(path) if path else None
        except (OSError, ValueError) as e:
            self.rep = {"kind": "scan", "title": "Can't open the report", "time": time.time(), "head": [str(e)],
                        "verdict": "review", "summary": str(path), "sections": [], "text": ""}
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        for side in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{side}")(16)
        if self.rep is None:
            box.append(self.hero_empty())
        else:
            box.append(self.hero(self.rep))
            for sec in self.rep.get("sections", []):
                if sec["title"] != "Verdict" and sec["items"]:
                    box.append(self.panel(sec))
        self.scroller.set_child(box)
        self.update_nav()

    def hero_empty(self) -> Gtk.Widget:
        hero = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        hero.add_css_class("hero")
        hero.append(_label("[ NO REPORTS YET ]", "kind"))
        hero.append(_label("Reports are saved after each login check, weekly sweep, clone and install check.", "dim"))
        return hero

    def hero(self, r: dict) -> Gtk.Widget:
        verdict = r.get("verdict", "clear")
        scan = r.get("kind") in ("clone", "install", "scan")
        hero = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        hero.add_css_class("hero")
        hero.add_css_class(verdict)
        self.brand.set_text(f"SENTRIX // {report.KIND_TITLE.get(r.get('kind'), 'REPORT').upper()}")
        self.set_title(f"Sentrix: {r.get('title', 'report')}")

        top = Gtk.Box(spacing=12)
        title = r.get("title") or "Report"
        for word in ("Login audit", "System sweep", "Boot audit"):
            if title.startswith(word):
                title = word
        kind = _label(f"[ {title.upper()} ]", "kind", wrap=False)
        kind.set_hexpand(True)
        kind.set_ellipsize(3)  # Pango.EllipsizeMode.END
        top.append(kind)
        top.append(_label(time.strftime("%a %d %b %Y  %H:%M", time.localtime(r.get("time", 0))), "when", wrap=False))
        hero.append(top)

        row = Gtk.Box(spacing=12)
        badge = _label((SCAN_VERDICT if scan else VERDICT).get(verdict, verdict.upper()), "verdict", verdict, wrap=False)
        badge.set_valign(Gtk.Align.START)
        row.append(badge)
        summary = _label(r.get("summary", ""), "summary", select=True)
        summary.set_hexpand(True)
        row.append(summary)
        hero.append(row)

        for h in r.get("head", []):
            hero.append(_label(h, "dim", select=True))
        if r.get("target"):
            hero.append(_label(f"target: {r['target']}", "dim", select=True))

        verdict_items = next((s["items"] for s in r.get("sections", []) if s["title"] == "Verdict"), [])
        if verdict_items:
            line = Gtk.Box()
            line.add_css_class("hairline")
            hero.append(line)
            hero.append(self.items(verdict_items))
        return hero

    def panel(self, sec: dict) -> Gtk.Widget:
        p = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        p.add_css_class("panel")
        head = Gtk.Box(spacing=10)
        title = _label(f"── {sec['title'].upper()}", "sec-title", wrap=False)
        title.set_hexpand(True)
        title.set_ellipsize(3)
        head.append(title)
        worst = _worst(sec["items"])
        n = sum(1 for i in sec["items"] if i["sev"] in ("high", "warn"))
        if worst:
            c = _label(f"{n} {'!' if worst == 'high' else 'warn'}", "count", worst, wrap=False)
            c.set_valign(Gtk.Align.CENTER)
            head.append(c)
        p.append(head)
        p.append(self.items(sec["items"]))
        return p

    def items(self, items: list[dict]) -> Gtk.Widget:
        grid = Gtk.Grid(column_spacing=12, row_spacing=6)
        for row, it in enumerate(items):
            sev = it.get("sev", "info")
            tag = _label(TAG.get(sev, ""), "tag", sev, wrap=False)
            tag.set_xalign(0.5)
            tag.set_valign(Gtk.Align.START)
            grid.attach(tag, 0, row, 1, 1)
            col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
            col.append(_label(it["text"], "text", sev, select=True))
            for d in it.get("detail", [])[:40]:
                col.append(_label(d, "detail", select=True))
            if len(it.get("detail", [])) > 40:
                col.append(_label(f"... {len(it['detail']) - 40} more (copy text for all)", "detail"))
            grid.attach(col, 1, row, 1, 1)
        return grid

    # --------------------------------------------------------- navigation
    def update_nav(self) -> None:
        self.rows = [r[2] for r in report.all_reports()]
        i = self.rows.index(self.path) if self.path in self.rows else -1
        self.older.set_sensitive(0 <= i < len(self.rows) - 1)
        self.newer.set_sensitive(i > 0)
        self.pos.set_text(f"{i + 1} / {len(self.rows)}" if i >= 0 else "")

    def step(self, d: int) -> None:
        if self.path in self.rows:
            i = self.rows.index(self.path) + d
            if 0 <= i < len(self.rows):
                self.load(self.rows[i])

    def copy(self, *_):
        if self.rep:
            Gdk.Display.get_default().get_clipboard().set(self.rep.get("text", ""))

    def on_key(self, _ctl, keyval, _code, state) -> bool:
        if keyval == Gdk.KEY_Escape or (keyval in (Gdk.KEY_w, Gdk.KEY_q) and state & Gdk.ModifierType.CONTROL_MASK):
            self.close()
            return True
        if keyval == Gdk.KEY_Left:
            self.step(+1)
            return True
        if keyval == Gdk.KEY_Right:
            self.step(-1)
            return True
        return False


class App(Gtk.Application):
    def __init__(self, path: Path | None = None):
        super().__init__(application_id=report.APP_ID, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.pending = path
        act = Gio.SimpleAction.new("open", GLib.VariantType.new("s"))
        act.connect("activate", lambda _a, p: self.show(Path(p.get_string())))
        self.add_action(act)
        self.connect("activate", lambda *_: self.show(self.pending or report.latest()))
        self.connect("startup", self.on_startup)

    def on_startup(self, *_):
        settings = Gtk.Settings.get_default()
        if settings:
            settings.set_property("gtk-application-prefer-dark-theme", True)
        css = Gtk.CssProvider()
        css.load_from_string(CSS) if hasattr(css, "load_from_string") else css.load_from_data(CSS.encode())
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css,
                                                  Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

    def show(self, path: Path | None) -> None:
        if path is not None and not path.exists():
            path = report.latest()
        for w in self.get_windows():  # the same report again: bring its window up
            if isinstance(w, Window) and w.path == path:
                w.present()
                return
        w = Window(self, path)
        w.connect("close-request", self.on_close)
        w.present()

    def on_close(self, win) -> bool:
        if len(self.get_windows()) <= 1:
            # last window: quit now instead of lingering as a D-Bus service
            GLib.idle_add(self.quit)
        return False


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    path = Path(args[0]).expanduser().resolve() if args else None
    app = App(path)
    if "--gapplication-service" in argv:
        return app.run([argv[0], "--gapplication-service"])
    app.register(None)
    if app.get_is_remote():  # a report window is already open: show it there
        if path:
            app.activate_action("open", GLib.Variant("s", str(path)))
        else:
            app.activate()
        return 0
    return app.run([argv[0]])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
