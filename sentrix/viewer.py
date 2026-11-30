"""The report window (GTK 4).

Opened by `sentrix report`, or by GNOME when a Sentrix notification is
clicked: the notification names this app (APP_ID) and an action, and GNOME
starts `sentrix viewer --gapplication-service` through D-Bus activation to
run it. The process quits as soon as its last window closes, so nothing
waits in the background.

Layout and colours follow the "FINAL · Console · Obsidian" frame in the
Figma file "Sentrix report window": a left rail with the verdict, counts and
the list of sections, and the sections as cards on the right.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Graphene", "1.0")
from gi.repository import Gdk, Gio, GLib, Graphene, Gtk  # noqa: E402

from . import report  # noqa: E402

# Obsidian palette (Figma variables, mode "Obsidian")
C = {
    "base": "#0C0C0D", "raised": "#111113", "panel": "#161618", "hover": "#1E1E21",
    "hair": "#242427", "strong": "#323236",
    "text": "#EDEDEF", "text2": "#A1A1A6", "muted": "#6B6B70", "accent": "#E8E8EA",
    "high": "#E26D6D", "high_t": "#241617", "warn": "#D4A35A", "warn_t": "#231D14",
    "ok": "#82B497", "ok_t": "#15201A",
}
MARK = Path(__file__).resolve().parent.parent / "share" / "sentrix-mark.svg"

CSS = f"""
window.sentrix {{ background-color: {C['base']}; color: {C['text']}; border-radius: 12px; }}
window.sentrix * {{ font-family: "Ubuntu Sans Mono", "DejaVu Sans Mono", monospace; }}
window.sentrix headerbar {{
  background: {C['raised']}; box-shadow: none; min-height: 44px; color: {C['text']};
  border-bottom: 1px solid {C['hair']};
}}
window.sentrix headerbar windowcontrols button {{ color: {C['text2']}; }}
.brand {{ font-weight: bold; letter-spacing: 2px; font-size: 10pt; color: {C['text']}; }}
.crumb, .when {{ color: {C['muted']}; font-size: 9.5pt; }}
.rail {{ background-color: {C['raised']}; border-right: 1px solid {C['hair']}; }}
.content {{ background-color: {C['base']}; }}
.verdict {{ background-color: {C['panel']}; border: 1px solid {C['hair']}; border-radius: 10px; padding: 14px 16px; }}
.pill {{ border-radius: 999px; padding: 2px 10px; font-weight: bold; font-size: 9pt; letter-spacing: 1px; color: {C['base']}; }}
.pill.alert {{ background-color: {C['high']}; }}
.pill.review {{ background-color: {C['warn']}; }}
.pill.clear {{ background-color: {C['ok']}; }}
.pill-note {{ font-size: 9pt; }}
.pill-note.alert {{ color: {C['high']}; }}
.pill-note.review {{ color: {C['warn']}; }}
.pill-note.clear {{ color: {C['ok']}; }}
.summary {{ font-weight: bold; font-size: 10.5pt; color: {C['text']}; }}
.small {{ font-size: 8.5pt; color: {C['muted']}; }}
.label {{ font-size: 8pt; font-weight: bold; letter-spacing: 1.5px; color: {C['muted']}; }}
.count-name {{ color: {C['text2']}; font-size: 9.5pt; }}
.count-n {{ font-weight: bold; font-size: 9.5pt; color: {C['text']}; }}
.count-n.high {{ color: {C['high']}; }}
.count-n.warn {{ color: {C['warn']}; }}
button.nav {{
  background: transparent; border: none; box-shadow: none; border-radius: 6px;
  padding: 5px 8px; min-height: 0; color: {C['text2']}; font-size: 9pt;
}}
button.nav:hover {{ background-color: {C['hover']}; color: {C['text']}; }}
.dot {{ min-width: 7px; min-height: 7px; border-radius: 99px; background-color: {C['ok']}; }}
.dot.high {{ background-color: {C['high']}; }}
.dot.warn {{ background-color: {C['warn']}; }}
.dot.info {{ background-color: {C['strong']}; }}
.card {{ background-color: {C['panel']}; border: 1px solid {C['hair']}; border-radius: 8px; padding: 12px 14px 10px 14px; }}
.card-title {{ font-size: 8pt; font-weight: bold; letter-spacing: 1.5px; color: {C['text2']}; }}
.card-count {{ font-size: 8.5pt; }}
.card-count.high {{ color: {C['high']}; }}
.card-count.warn {{ color: {C['warn']}; }}
.tag {{ font-size: 7.5pt; font-weight: bold; letter-spacing: 1px; border-radius: 4px; padding: 1px 0; border: 1px solid transparent; min-width: 44px; }}
.tag.high {{ color: {C['high']}; background-color: {C['high_t']}; border-color: alpha({C['high']}, 0.55); }}
.tag.warn {{ color: {C['warn']}; background-color: {C['warn_t']}; border-color: alpha({C['warn']}, 0.55); }}
.tag.ok {{ color: {C['ok']}; background-color: {C['ok_t']}; border-color: alpha({C['ok']}, 0.45); }}
.tag.note, .tag.info {{ color: {C['muted']}; }}
.text {{ color: {C['text']}; font-size: 10pt; }}
.text.note {{ color: {C['text2']}; }}
.detail {{ color: {C['muted']}; font-size: 8.5pt; }}
.footer {{ background-color: {C['raised']}; border-top: 1px solid {C['hair']}; padding: 9px 14px; }}
window.sentrix button.plain {{
  background: {C['panel']}; background-image: none; color: {C['text2']}; border: 1px solid {C['hair']};
  border-radius: 7px; box-shadow: none; padding: 4px 12px; min-height: 0;
}}
window.sentrix button.plain:hover {{ background-color: {C['hover']}; color: {C['text']}; }}
window.sentrix button.plain:disabled {{ color: {C['strong']}; }}
window.sentrix button.primary {{
  background: {C['accent']}; background-image: none; color: {C['base']}; border: none; border-radius: 7px;
  box-shadow: none; padding: 5px 22px; min-height: 0; font-weight: bold; letter-spacing: 1px;
}}
window.sentrix button.primary:hover {{ background: #FFFFFF; background-image: none; }}
window.sentrix scrollbar slider {{ background-color: {C['strong']}; border-radius: 99px; min-width: 4px; }}
window.sentrix scrollbar {{ background: transparent; border: none; }}
"""

TAG = {"high": "HIGH", "warn": "WARN", "ok": "OK", "note": "·", "info": "·"}
VERDICT = {"alert": "CHECK THIS", "review": "REVIEW", "clear": "ALL CLEAR"}
SCAN_VERDICT = {"alert": "DANGER", "review": "REVIEW", "clear": "CLEAN"}
# login report: rail counts from these sections (name, section title, what to count)
BOOT_COUNTS = [("boots", "Power on and off", "on"), ("logins", "Logins by method", "login"),
               ("failed", "Failed attempts", "flag"), ("face / photo", "Face unlock: someone else or a photo", "flag"),
               ("usb", "USB storage", "usb"), ("changes", "Changes since the last check", "items")]


def _label(text: str, *classes: str, wrap: bool = True, select: bool = False, xalign: float = 0) -> Gtk.Label:
    lab = Gtk.Label(label=text, xalign=xalign, wrap=wrap, selectable=select)
    if wrap:
        lab.set_wrap_mode(2)  # Pango.WrapMode.WORD_CHAR
    for c in classes:
        lab.add_css_class(c)
    return lab


def _box(vertical: bool = True, spacing: int = 0, *classes: str) -> Gtk.Box:
    b = Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL, spacing=spacing)
    for c in classes:
        b.add_css_class(c)
    return b


def _labels(w: Gtk.Widget):
    child = w.get_first_child()
    while child is not None:
        if isinstance(child, Gtk.Label):
            yield child
        yield from _labels(child)
        child = child.get_next_sibling()


def _worst(items: list[dict]) -> str:
    sevs = {i["sev"] for i in items}
    return next((s for s in ("high", "warn") if s in sevs), "ok")


def _flagged(items: list[dict]) -> int:
    return sum(1 for i in items if i["sev"] in ("high", "warn"))


def _counts(r: dict) -> list[tuple[str, str, str]]:
    """(name, number, severity) for the rail."""
    secs = {s["title"]: s["items"] for s in r.get("sections", [])}
    if r.get("kind") == "boot" and "Power on and off" in secs:
        out = []
        for name, title, how in BOOT_COUNTS:
            items = secs.get(title, [])
            if how == "on":
                n = sum(1 for i in items if i["text"].startswith("on "))
            elif how == "login":
                n = sum(1 for i in items if "  login  " in i["text"])
            elif how == "usb":
                n = next((int(w) for i in items for w in i["text"].split() if w.isdigit()), 0)
            elif how == "items":
                n = sum(1 for i in items if not i["text"].startswith(("nothing", "first run")))
            else:
                n = _flagged(items)
            sev = _worst(items) if how in ("flag", "items", "usb") and n else "info"
            out.append((name, str(n), sev))
        return out
    every = [i for s in r.get("sections", []) if s["title"] != "Verdict" for i in s["items"]]
    return [("high", str(sum(i["sev"] == "high" for i in every)), "high"),
            ("warn", str(sum(i["sev"] == "warn" for i in every)), "warn"),
            ("notes", str(sum(i["sev"] in ("note", "info") for i in every)), "info")]


class Window(Gtk.ApplicationWindow):
    def __init__(self, app: "App", path: Path | None):
        super().__init__(application=app, title="Sentrix report")
        self.add_css_class("sentrix")
        self.set_default_size(900, 760)
        self.path = path
        self.rep: dict | None = None
        self.cards: dict[str, Gtk.Widget] = {}

        bar = Gtk.HeaderBar()
        title = _box(False, 10)
        if MARK.exists():
            img = Gtk.Image.new_from_file(str(MARK))
            img.set_pixel_size(18)
            title.append(img)
        title.append(_label("SENTRIX", "brand", wrap=False))
        self.crumb = _label("/  report", "crumb", wrap=False)
        title.append(self.crumb)
        bar.set_title_widget(Gtk.Box())
        bar.pack_start(title)
        self.when = _label("", "when", wrap=False)
        bar.pack_end(self.when)
        self.set_titlebar(bar)

        outer = _box(True, 0)
        self.body = _box(False, 0)
        self.body.set_vexpand(True)
        outer.append(self.body)

        foot = _box(False, 8, "footer")
        self.older = Gtk.Button(label="‹ older")
        self.newer = Gtk.Button(label="newer ›")
        copy = Gtk.Button(label="copy text")
        close = Gtk.Button(label="Close")
        for b in (self.older, self.newer, copy):
            b.add_css_class("plain")
        close.add_css_class("primary")
        self.older.connect("clicked", lambda *_: self.step(+1))
        self.newer.connect("clicked", lambda *_: self.step(-1))
        copy.connect("clicked", self.copy)
        close.connect("clicked", lambda *_: self.close())
        self.pos = _label("", "small", wrap=False)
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
        while (child := self.body.get_first_child()) is not None:
            self.body.remove(child)
        self.cards = {}
        r = self.rep or {"kind": "boot", "verdict": "clear", "summary": "No reports yet",
                         "head": ["Reports are saved after each login check, weekly sweep, clone and install check."],
                         "sections": [], "time": time.time()}
        kind = report.KIND_TITLE.get(r.get("kind"), "report").lower()
        self.crumb.set_text(f"/  {kind}")
        self.when.set_text(time.strftime("%a %d %b %Y · %H:%M", time.localtime(r.get("time", 0))))
        self.set_title(f"Sentrix: {r.get('title', 'report')}")

        sections = [s for s in r.get("sections", []) if s["title"] != "Verdict" and s["items"]]
        self.body.append(self.rail(r, sections))
        self.scroller = Gtk.ScrolledWindow(hexpand=True, vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        self.scroller.add_css_class("content")
        col = _box(True, 12)
        for side in ("top", "bottom", "start", "end"):
            getattr(col, f"set_margin_{side}")(16)
        for sec in sections:
            card = self.card(sec)
            self.cards[sec["title"]] = card
            col.append(card)
        if not sections:
            col.append(_label("Nothing else in this report.", "small"))
        self.scroller.set_child(col)
        self.body.append(self.scroller)
        self.update_nav()

    def rail(self, r: dict, sections: list[dict]) -> Gtk.Widget:
        scan = r.get("kind") in ("clone", "install", "scan")
        verdict = r.get("verdict", "clear")
        rail = _box(True, 16, "rail")
        rail.set_size_request(280, -1)
        for side in ("top", "bottom", "start", "end"):
            getattr(rail, f"set_margin_{side}")(0)
        inner = _box(True, 16)
        for side in ("top", "bottom", "start", "end"):
            getattr(inner, f"set_margin_{side}")(16)

        v = _box(True, 8, "verdict")
        top = _box(False, 10)
        top.append(_label((SCAN_VERDICT if scan else VERDICT).get(verdict, verdict.upper()), "pill", verdict, wrap=False))
        n_alerts, n_notes = len(r.get("alerts", [])), len(r.get("notes", []))
        note = (f"{n_alerts} alert{'s' if n_alerts != 1 else ''}" if n_alerts else
                f"{n_notes} note{'s' if n_notes != 1 else ''}" if n_notes else "nothing found")
        top.append(_label(note, "pill-note", verdict, wrap=False))
        v.append(top)
        v.append(_label(r.get("summary", ""), "summary", select=True))
        for h in r.get("head", []):
            v.append(_label(h, "small", select=True))
        if r.get("target"):
            v.append(_label(r["target"], "small", select=True))
        inner.append(v)

        verdict_items = next((s["items"] for s in r.get("sections", []) if s["title"] == "Verdict"), [])
        flagged = [i for i in verdict_items if i["sev"] in ("high", "warn")]
        if flagged:
            box = _box(True, 6)
            box.append(_label("TO CHECK", "label"))
            for it in flagged:
                row = _box(False, 8)
                dot = Gtk.Box(valign=Gtk.Align.START)
                dot.set_margin_top(5)
                dot.add_css_class("dot")
                dot.add_css_class(it["sev"])
                row.append(dot)
                row.append(_label(it["text"], "count-name", select=True))
                box.append(row)
            inner.append(box)

        counts = _box(True, 2)
        counts.append(_label("COUNTS", "label"))
        for name, n, sev in _counts(r):
            row = _box(False, 0)
            row.set_margin_top(3)
            row.append(_label(name, "count-name", wrap=False))
            row.append(Gtk.Box(hexpand=True))
            row.append(_label(n, "count-n", sev, wrap=False))
            counts.append(row)
        inner.append(counts)

        if sections:
            nav = _box(True, 1)
            nav.append(_label("SECTIONS", "label"))
            for sec in sections:
                b = Gtk.Button()
                b.add_css_class("nav")
                row = _box(False, 8)
                dot = Gtk.Box(valign=Gtk.Align.CENTER)
                dot.add_css_class("dot")
                w = _worst(sec["items"])
                dot.add_css_class(w if w != "ok" else "ok" if any(i["sev"] == "ok" for i in sec["items"]) else "info")
                row.append(dot)
                lab = _label(sec["title"], wrap=False)
                lab.set_ellipsize(3)
                row.append(lab)
                b.set_child(row)
                b.connect("clicked", lambda _b, t=sec["title"]: self.scroll_to(t))
                nav.append(b)
            inner.append(nav)

        # keep the rail narrow: wrapping labels would otherwise ask for their whole width
        for lab in _labels(inner):
            if lab.get_wrap():
                lab.set_max_width_chars(28)
        sw = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        sw.set_child(inner)
        rail.append(sw)
        rail.set_hexpand(False)
        return rail

    def card(self, sec: dict) -> Gtk.Widget:
        card = _box(True, 4, "card")
        head = _box(False, 8)
        head.set_margin_bottom(4)
        t = _label(sec["title"].upper(), "card-title", wrap=False)
        t.set_hexpand(True)
        t.set_ellipsize(3)
        head.append(t)
        n, w = _flagged(sec["items"]), _worst(sec["items"])
        if n:
            head.append(_label(f"{n} {'to check' if w == 'high' else 'to look at'}", "card-count", w, wrap=False))
        card.append(head)
        grid = Gtk.Grid(column_spacing=12, row_spacing=8)
        for row, it in enumerate(sec["items"]):
            sev = it.get("sev", "info")
            tag = _label(TAG.get(sev, "·"), "tag", sev, wrap=False, xalign=0.5)
            tag.set_valign(Gtk.Align.START)
            grid.attach(tag, 0, row, 1, 1)
            col = _box(True, 2)
            col.set_hexpand(True)
            col.append(_label(it["text"], "text", sev, select=True))
            details = it.get("detail", [])
            for d in details[:40]:
                col.append(_label(d, "detail", select=True))
            if len(details) > 40:
                col.append(_label(f"... {len(details) - 40} more (copy text for all)", "detail"))
            grid.attach(col, 1, row, 1, 1)
        card.append(grid)
        return card

    def scroll_to(self, title: str) -> None:
        card = self.cards.get(title)
        child = self.scroller.get_child()
        if card is None or child is None:
            return
        ok, point = card.compute_point(child, Graphene.Point())
        if ok:
            self.scroller.get_vadjustment().set_value(max(0, point.y - 16))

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
