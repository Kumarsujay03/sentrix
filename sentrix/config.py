"""Settings: ~/.config/sentrix/sentrix.conf

One `name = value` per line; values are written like JSON (true, 60, "text",
[1, 2]). A line starting with # is ignored, so every setting is listed with
its explanation, and the ones left at their default stay commented out.
Updates add new settings to the file (commented out) without touching yours.
"""
from __future__ import annotations

import json
import os
import pwd
import re
import shutil
import subprocess
from pathlib import Path

DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "sentrix"
FILE = DIR / "sentrix.conf"
OLD_JSON = DIR / "config.json"

# (section, name, default, explanation)
SETTINGS = [
    ("Login audit (a report after each login)", None, None, None),
    ("boot", "boot_check", True,
     "Check what happened since the last login (boots, logins, failed attempts, changes)\n"
     "and show a notification. false: no check at login (sentrix boot still works)."),
    ("boot", "owners", [],
     'Linux accounts allowed to log in to this laptop. Empty [] means just you.\n'
     'A login by anyone else is flagged. Example: ["alex", "guest"]'),
    ("boot", "quiet_hours", [3, 8],
     "Hours (24 h clock, start and end) when nobody should be using the laptop.\n"
     "A power-on or wake-up in this window is flagged. [] turns this off."),

    ("Clone and install checks", None, None, None),
    ("checks", "clone_check", True,
     "Check every new git clone for malware tricks (the clone always finishes)."),
    ("checks", "install_check", True,
     "Check npm/yarn/pnpm/bun/pip/uv/cargo/make installs before they run."),
    ("checks", "package_check", True,
     "Also check every package an npm or pip install downloads (the dependency tree),\n"
     "before and after the install. false: only the repo itself is checked."),
    ("checks", "ask_on", "danger",
     'When to stop and ask "Install anyway? [y/N]":\n'
     '"danger" (known malware or a HIGH finding) or "review" (also warnings).'),
    ("checks", "trusted_owners", [],
     'GitHub accounts whose repos skip the repo check (your own code).\n'
     'Their packages are still checked. Example: ["your-github-name"]'),
    ("checks", "after_install_seconds", 60,
     "Most seconds the after-install check may spend reading new packages."),

    ("Weekly sweep", None, None, None),
    ("sweep", "sweep_every", "weekly",
     '"daily", "weekly", "every 15 days", "monthly", or any systemd OnCalendar value.\n'
     "Applied at your next login or the next daily update."),
    ("sweep", "sweep_folders", [],
     'Extra folders for YARA and ClamAV to scan, besides Downloads, temp folders\n'
     'and start-up folders. Example: ["~/Desktop", "~/projects"]'),
    ("sweep", "use_yara", True, "Use YARA malware rules when the yara command is installed."),
    ("sweep", "use_clamav", True, "Use ClamAV antivirus signatures when ClamAV is installed."),

    ("Notifications", None, None, None),
    ("notify", "notify_all_clear", True,
     'Notify even when nothing was found ("all clear"). false: only when there is a problem.'),

    ("Updates and privacy", None, None, None),
    ("update", "auto_update", True,
     "Install new sentrix releases by itself (checked daily, SHA-256 verified).\n"
     "false: only a notification that a new version exists."),
    ("update", "online_lookups", True,
     "Look packages up online: OSV (known malware and vulnerabilities) and the\n"
     "npm/PyPI download counts for look-alike names. Only names and versions are sent.\n"
     "false: offline; the malware database and look-alike checks are skipped."),
]
DEFAULTS = {name: default for _, name, default, _ in SETTINGS if name}

HEADER = """\
# sentrix settings
#
# Each setting is explained above its line. Lines starting with # are off and
# show the default; to change one, remove the # and edit the value.
# Values are written like JSON: true / false, numbers, "text", ["a", "b"].
# Changes apply the next time sentrix runs; nothing needs restarting.
# See them in effect with: sentrix config
"""

LINE_RE = re.compile(r"^\s*(#\s*)?([a-z_]+)\s*=\s*(.*?)\s*$")


def _value(raw: str):
    raw = raw.strip()
    if not raw.startswith(("\"", "[", "{")) and " #" in raw:
        raw = raw.split(" #", 1)[0].strip()
    try:
        return json.loads(raw)
    except ValueError:
        return raw.strip("\"'")


def _dump(v) -> str:
    return json.dumps(v, ensure_ascii=False)


def read_file(path: Path | None = None) -> tuple[dict, set]:
    """(active settings, every name mentioned, active or commented)"""
    path = path or FILE
    active, seen = {}, set()
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return active, seen
    for line in lines:
        m = LINE_RE.match(line)
        if not m or m.group(2) not in DEFAULTS:
            continue
        seen.add(m.group(2))
        if not m.group(1):
            active[m.group(2)] = _value(m.group(3))
    return active, seen


def load() -> dict:
    cfg = dict(DEFAULTS)
    if FILE.exists():
        cfg.update(read_file()[0])
    else:
        try:
            cfg.update(json.loads(OLD_JSON.read_text()))
        except (OSError, ValueError):
            pass
    if not cfg.get("owners"):
        cfg["owners"] = [pwd.getpwuid(os.getuid()).pw_name]
    return cfg


def _block(name: str, default, help_: str, value=None, active: bool = False) -> str:
    lines = [f"# {h}" if h else "#" for h in help_.splitlines()]
    v = value if active else default
    lines.append(f"{'' if active else '# '}{name} = {_dump(v)}")
    return "\n".join(lines)


def render(values: dict) -> str:
    """The whole file: every setting, the ones in `values` active."""
    out = [HEADER]
    for section, name, default, help_ in SETTINGS:
        if name is None:
            out.append(f"\n# ---- {section} " + "-" * max(4, 60 - len(section)) + "\n")
            continue
        out.append(_block(name, default, help_, values.get(name), name in values) + "\n")
    return "\n".join(out)


def init(trusted_owner: str | None = None) -> str:
    """Create the file (moving old config.json settings over) or add new settings to it."""
    DIR.mkdir(parents=True, exist_ok=True)
    old_name = DIR / "guardpost.conf"  # Sentrix was called Guardpost before 2.0
    if old_name.exists() and not FILE.exists():
        old_name.rename(FILE)
        text = FILE.read_text()
        # the explanations in the file name the command; values are left alone
        out = []
        for line in text.splitlines(keepends=True):
            if line.startswith("#"):
                line = line.replace("guardpost", "sentrix").replace("Guardpost", "Sentrix")
            out.append(line)
        FILE.write_text("".join(out))
    if not FILE.exists():
        values = {}
        try:
            old = json.loads(OLD_JSON.read_text())
            values = {k: v for k, v in old.items() if k in DEFAULTS and v != DEFAULTS[k]}
            OLD_JSON.rename(OLD_JSON.with_name("config.json.old"))
        except (OSError, ValueError):
            pass
        if trusted_owner and "trusted_owners" not in values:
            values["trusted_owners"] = [trusted_owner]
        FILE.write_text(render(values))
        return "created"
    # an update may bring new settings: add them, commented out, at the end
    _, seen = read_file()
    missing = [s for s in SETTINGS if s[1] and s[1] not in seen]
    if not missing:
        return "up to date"
    with open(FILE, "a") as f:
        f.write("\n# ---- added by a sentrix update " + "-" * 27 + "\n\n")
        for _, name, default, help_ in missing:
            f.write(_block(name, default, help_) + "\n\n")
    return f"added {', '.join(s[1] for s in missing)}"


def set_value(name: str, value) -> None:
    """Change one setting in the file (used by the Sentrix app). A value equal
    to the default is written commented out, like the rest of the file."""
    if name not in DEFAULTS:
        raise KeyError(name)
    if not FILE.exists():
        init()
    lines = FILE.read_text().splitlines()
    new = f"# {name} = {_dump(DEFAULTS[name])}" if value == DEFAULTS[name] else f"{name} = {_dump(value)}"
    done = False
    for i, line in enumerate(lines):
        m = LINE_RE.match(line)
        if not m or m.group(2) != name:
            continue
        if not done:
            lines[i], done = new, True
        elif not m.group(1):  # a second active line would win: comment it out
            lines[i] = "# " + line
    if not done:
        lines.append(new)
    tmp = FILE.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n")
    tmp.replace(FILE)


def problems() -> list[str]:
    """Settings with the wrong kind of value (they fall back to the default)."""
    out = []
    active, _ = read_file()
    for k, v in active.items():
        d = DEFAULTS[k]
        if isinstance(d, bool) and not isinstance(v, bool):
            out.append(f"{k} should be true or false, not {_dump(v)}")
        elif isinstance(d, int) and not isinstance(d, bool) and (isinstance(v, bool) or not isinstance(v, (int, float))):
            out.append(f"{k} should be a number, not {_dump(v)}")
        elif isinstance(d, list) and not isinstance(v, list):
            out.append(f"{k} should be a list like [\"a\", \"b\"], not {_dump(v)}")
        elif k == "quiet_hours" and v and not (len(v) == 2 and all(isinstance(h, int) and 0 <= h <= 24 for h in v)):
            out.append("quiet_hours should be [start, end] hours between 0 and 24, or []")
        elif k == "ask_on" and v not in ("danger", "review"):
            out.append('ask_on should be "danger" or "review"')
    return out


def get(name: str):
    """A setting, falling back to its default when the value has the wrong kind."""
    v = load().get(name, DEFAULTS.get(name))
    d = DEFAULTS.get(name)
    if isinstance(d, bool):
        return v if isinstance(v, bool) else d
    if isinstance(d, int):
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else d
    if isinstance(d, list):
        return v if isinstance(v, list) else d
    if name == "ask_on":
        return v if v in ("danger", "review") else d
    return v


# ------------------------------------------------------------ sweep timer

SCHEDULES = {"daily": "daily", "weekly": "weekly", "monthly": "monthly",
             "every 15 days": "*-*-01,15", "fortnightly": "*-*-01,15", "biweekly": "*-*-01,15"}


def apply_schedule() -> None:
    """Write the sweep schedule as a systemd override, if it changed."""
    every = str(get("sweep_every") or "weekly").strip()
    cal = SCHEDULES.get(every.lower(), every)
    units = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "systemd" / "user"
    if not (units / "sentrix-sweep.timer").exists() or not shutil.which("systemctl"):
        return
    drop = units / "sentrix-sweep.timer.d" / "schedule.conf"
    want = f"# written by sentrix from sweep_every in {FILE}\n[Timer]\nOnCalendar=\nOnCalendar={cal}\n"
    if cal == "weekly":
        if drop.exists():
            drop.unlink()
        else:
            return
    else:
        try:
            if drop.read_text() == want:
                return
        except OSError:
            pass
        if subprocess.run(["systemd-analyze", "calendar", cal], capture_output=True).returncode != 0:
            return  # not a valid schedule; keep the old one (`sentrix config` says so)
        drop.parent.mkdir(parents=True, exist_ok=True)
        drop.write_text(want)
    subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True)
    subprocess.run(["systemctl", "--user", "restart", "sentrix-sweep.timer"], capture_output=True)
