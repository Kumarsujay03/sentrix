"""sentrix: a login audit and a malware check for code you download."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import __version__, bootaudit, config, deps, feeds, osv, popular, report, sweep, ui
from .scanner import HIGH, LOW, MEDIUM, Finding, Scan, clamav

CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "sentrix"
SCANS = CACHE / "scans"
SCAN_VERDICT = {"danger": "alert", "review": "review", "clean": "clear"}


def _off() -> bool:
    """SENTRIX_OFF=1 skips the checks once (GUARDPOST_OFF, the old name, still works)."""
    return bool(os.environ.get("SENTRIX_OFF") or os.environ.get("GUARDPOST_OFF"))


def _sev_label(sev: str) -> str:
    return {HIGH: ui.red(" HIGH "), MEDIUM: ui.yellow(" WARN "), LOW: ui.dim(" note ")}[sev]
VERDICT_TEXT = {
    "danger": "DANGER: don't install, build or open this in VS Code until you've read the HIGH items.",
    "review": "REVIEW: nothing clearly malicious, but read the WARN items before installing.",
    "clean": "LOOKS CLEAN: no signs of malware found.",
}


def _git(root: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _cache_path(root: Path) -> Path:
    return SCANS / (hashlib.sha1(str(root.resolve()).encode()).hexdigest()[:16] + ".json")


def do_scan(root: Path, label: str | None = None, slow_ok: bool = False, kind: str = "scan") -> tuple[Scan, float, Path]:
    """Scan a folder; returns (scan, seconds, saved report)."""
    t0 = time.time()
    s = Scan(root).run()
    s.findings = clamav(root, slow_ok) + s.findings
    took = time.time() - t0
    data = s.to_json()
    data.update(label=label or root.name, head=_git(root, "rev-parse", "HEAD"),
                remote=_git(root, "remote", "get-url", "origin"), time=time.time())
    SCANS.mkdir(parents=True, exist_ok=True)
    cp = _cache_path(root)
    cp.write_text(json.dumps(data, indent=1))
    with ui.colored():
        text = render(s, label or root.name, took, full=True)
    cp.with_suffix(".txt").write_text(ui.strip(text) + "\n")
    v = s.verdict()
    c = s.counts()
    summary = {"danger": f"{c[HIGH]} serious problem{'s' if c[HIGH] != 1 else ''} found. Don't install, build or open it "
                         "in VS Code until you've read them.",
               "review": f"Nothing clearly malicious, but {c[MEDIUM]} warning{'s' if c[MEDIUM] != 1 else ''} to read "
                         "before installing.",
               "clean": f"No signs of malware in {s.files} files."}[v]
    rep = report.build(kind, text, SCAN_VERDICT[v], summary, target=str(label or root))
    rep["title"] = f"{report.KIND_TITLE.get(kind, 'Scan')}: {label or root.name}"
    return s, took, report.save(rep)


def render(s: Scan, label: str, took: float, full: bool, limit: int = 15) -> str:
    L = [ui.h1(f"sentrix scan: {label}") + ui.dim(f"  {s.files} files, {took:.1f} s" +
                                                    (" (stopped at the file limit)" if s.truncated else ""))]
    if s.hooks:
        L.append(ui.h2("Runs automatically when you install or build"))
        L += [f"   {h[:150]}" for h in s.hooks[:10]]
    shown = [f for f in s.findings if full or f.severity != LOW]
    if shown:
        L.append(ui.h2("Findings"))
        # group identical titles so one noisy rule doesn't bury the rest
        seen: dict[tuple, int] = {}
        printed = 0
        for f in shown:
            key = (f.severity, f.what)
            seen[key] = seen.get(key, 0) + 1
            if seen[key] > (6 if full else 2) or (printed >= limit and not full):
                continue
            printed += 1
            loc = f"{f.file}:{f.line}" if f.line else f.file
            L.append(f"{_sev_label(f.severity)} {ui.bold(f.what)}")
            L.append(f"        {loc}")
            if f.snippet:
                L.append(ui.dim(f"        > {f.snippet}"))
            L.append(f"        {f.why}")
        hidden = len(shown) - printed
        if hidden > 0:
            L.append(ui.dim(f"   ... {hidden} more of the same kinds"))
    c = s.counts()
    v = s.verdict()
    colour = {"danger": ui.red, "review": ui.yellow, "clean": ui.green}[v]
    L.append("")
    L.append(ui.h2("Verdict"))
    L.append(colour(f"   {VERDICT_TEXT[v]}") + ui.dim(f"  ({c[HIGH]} high, {c[MEDIUM]} warn, {c[LOW]} notes)"))
    return "\n".join(L)


def ask(question: str) -> bool:
    """Ask on the terminal itself (works even when stdin is a pipe). No
    terminal means no one to ask, which counts as no. A terminal can't be
    opened read-write in Python ("not seekable"), so it's opened twice."""
    try:
        tin = open("/dev/tty", "r")
        tout = open("/dev/tty", "w")
    except OSError:
        return False
    try:
        with tin, tout:
            tout.write(question)
            tout.flush()
            return tin.readline().strip().lower() in ("y", "yes")
    except (OSError, KeyboardInterrupt):
        return False


# --------------------------------------------------------------- commands

BRIDGE = Path.home() / ".local/bin/guardpost"
BRIDGE_MARK = "# sentrix bridge"


def _drop_bridge() -> None:
    """The guardpost command left by the move to Sentrix serves terminals that
    were open during the update; after a new login there are none."""
    try:
        if BRIDGE_MARK in BRIDGE.read_text(errors="replace")[:300]:
            BRIDGE.unlink()
    except OSError:
        pass


def cmd_boot(a) -> int:
    if a.last:
        r = bootaudit.latest_report()
        if not r:
            print("No report yet. Run: sentrix boot")
            return 1
        print(report.load(r)["text"])
        return 0
    started = time.time()
    if a.notify:
        _drop_bridge()
        config.apply_schedule()  # sweep_every takes effect at login
        if not config.get("boot_check"):
            return 0
    text, alerts, summary, path = bootaudit.audit(days=a.days, save=not a.no_save)
    if a.notify:
        # the check runs straight away; only the notification waits for the
        # desktop to settle, so it's seen (--delay counts from the start)
        time.sleep(max(0.0, a.delay - (time.time() - started)))
        bootaudit.notify(summary, alerts, path)
        return 0  # from the timer: findings go in the report, not a "failed" unit
    print(ui.out(text))
    return 1 if alerts else 0


def _clone(url: str, dest: Path) -> bool:
    empty = dest.parent / "template"
    empty.mkdir(exist_ok=True)
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    r = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
                        "clone", "--quiet", "--depth", "1", "--no-recurse-submodules", f"--template={empty}",
                        url, str(dest)], env=env, timeout=600)
    return r.returncode == 0


def scan_url(url: str, quiet: bool = False, kind: str = "scan") -> Scan | None:
    tmp = Path(tempfile.mkdtemp(prefix="sentrix-"))
    try:
        from . import progress
        with progress.Step(f"Fetching {url}", detail="into a temporary folder; nothing runs") as st:
            ok = _clone(url, tmp / "repo")
            st.done(f"Fetched {url}")
        if not ok:
            print(ui.red(f"sentrix: couldn't fetch {url}"))
            return None
        s, took, path = do_scan(tmp / "repo", label=url, kind=kind)
        print(ui.out(_colored_render(s, url, took)))
        if s.verdict() != "clean":
            print(ui.dim("See it in a window: sentrix report"))
        return s
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _colored_render(s: Scan, label: str, took: float, full: bool = False) -> str:
    with ui.colored():
        return render(s, label, took, full=full)


def cmd_scan(a) -> int:
    target = a.target or "."
    if re.match(r"(https?://|git@|ssh://|git://)", target) or re.match(r"^[\w.-]+/[\w.-]+$", target) and not os.path.exists(target):
        url = target if not re.match(r"^[\w.-]+/[\w.-]+$", target) else f"https://github.com/{target}"
        s = scan_url(url)
        return 2 if s is None else (1 if s.verdict() == "danger" else 0)
    if a.after_clone and not config.get("clone_check"):
        return 0
    root = Path(target).resolve()
    if not root.is_dir():
        print(f"sentrix: {target} is not a folder")
        return 2
    if _off():
        return 0
    if not a.after_clone and root in (Path.home().resolve(), Path("/")):
        print(ui.yellow(f"sentrix scan checks code you downloaded, one project at a time; {root} is your whole "
                        f"{'home folder' if root != Path('/') else 'system'}.") + "\n" +
              ui.dim("   For everything on the laptop use: sentrix sweep\n"
                     "   To check one project: sentrix scan ~/path/to/project"))
        if not a.yes and not ask("Scan it anyway? It can take several minutes. [y/N] "):
            return 0
    s, took, path = do_scan(root, slow_ok=not a.after_clone, kind="clone" if a.after_clone else "scan")
    if a.json:
        print(json.dumps(s.to_json(), indent=1))
    elif a.after_clone:
        v = s.verdict()
        if v == "clean" and not s.hooks:
            print(ui.green(f"sentrix: {root.name} looks clean") + ui.dim(f" ({s.files} files checked, nothing runs on install)"))
        elif v == "clean":
            print(ui.green(f"sentrix: {root.name} looks clean") + ui.dim(f" ({s.files} files checked)"))
            for h in s.hooks[:5]:
                print(ui.dim(f"   on install: {h[:140]}"))
        else:
            print(ui.out(_colored_render(s, root.name, took)))
            print(ui.dim("See it in a window: sentrix report"))
            if v == "danger":
                report.notify(f"Sentrix: DANGER in {root.name}", "Don't install, build or open it in VS Code "
                              "until you've read the report.", path, urgent=True, tag="clone")
    else:
        print(ui.out(_colored_render(s, root.name, took, full=a.all)))
        if not a.all and any(f.severity == LOW for f in s.findings):
            print(ui.dim("Notes hidden; see all with --all, or in a window: sentrix report"))
    return 1 if s.verdict() == "danger" else 0


def _project_root(start: Path, marker: str | None) -> Path:
    top = _git(start, "rev-parse", "--show-toplevel")
    if top:
        return Path(top)
    if marker:
        p = start
        while p != p.parent:
            if (p / marker).exists():
                return p
            p = p.parent
    return start


def _guard_local(root: Path) -> bool:
    """Scan (or reuse a scan at the same commit) and decide whether to go on."""
    if _trusted(root):
        return True
    head = _git(root, "rev-parse", "HEAD")
    dirty = ""  # your own edits don't need a rescan; a new commit (pull) does
    cp = _cache_path(root)
    s = None
    try:
        old = json.loads(cp.read_text())
        if head and old.get("head") == head and not dirty and time.time() - old.get("time", 0) < 30 * 86400:
            verdict = old["verdict"]
            if verdict == "clean":
                return True
            if verdict == "review":
                print(ui.yellow(f"sentrix: {root.name} had {old['counts']['medium']} warning(s) when checked; "
                                "see them with: sentrix reports"))
                return True
    except (OSError, ValueError, KeyError):
        pass
    print(ui.dim(f"sentrix: checking {root} before installing ..."))
    s, took, path = do_scan(root, kind="install")
    v = s.verdict()
    if v == "clean":
        print(ui.green(f"sentrix: {root.name} looks clean") + ui.dim(f" ({s.files} files)"))
        return True
    print(ui.out(_colored_render(s, root.name, took)))
    print(ui.dim("See it in a window: sentrix report"))
    if v == "review" and config.get("ask_on") != "review":
        return True
    return ask(ui.red("Install anyway? [y/N] "))


def _trusted(root: Path) -> bool:
    """Your own work: a git repo with no remote, or one under a GitHub owner you trust."""
    if not (root / ".git").exists() and not _git(root, "rev-parse", "--git-dir"):
        return False
    remotes = _git(root, "remote", "-v")
    if not remotes:
        return True
    owners = config.get("trusted_owners")
    urls = {l.split()[1] for l in remotes.splitlines() if len(l.split()) > 1}
    return bool(owners) and all(any(re.search(rf"[:/]{re.escape(o)}/", u, re.I) for o in owners) for u in urls)


def _guard_names(names: list[str], eco: str) -> bool:
    bad = [(n, popular.lookalike(n, eco)) for n in names]
    bad = [(n, k) for n, k in bad if k and not popular.is_popular(n, eco)]
    if not bad:
        return True
    for n, k in bad:
        print(ui.red(f"sentrix: '{n}' is one letter away from the popular package '{k}'. "
                     "Look-alike names are a common way to slip in malware."))
    return ask(ui.red("Install anyway? [y/N] "))


DEPS_CACHE = CACHE / "deps"


def _deps_key(root: Path, args: list[str]) -> str:
    h = hashlib.sha1(" ".join(args).encode() + str(root).encode())
    for f in ("package.json", "package-lock.json", "requirements.txt", "pyproject.toml"):
        try:
            h.update((root / f).read_bytes())
        except OSError:
            pass
    return h.hexdigest()[:20]


def _layer2(run, key: str) -> bool:
    """Run a dependency check (reusing a clean result from the last day) and decide."""
    DEPS_CACHE.mkdir(parents=True, exist_ok=True)
    marker = DEPS_CACHE / key
    try:
        if time.time() - marker.stat().st_mtime < 86400:
            return True
    except OSError:
        pass
    if not config.get("package_check"):
        return True
    rep = run()
    print(ui.out(_save_deps(rep, "before install")))
    if rep.danger() or (config.get("ask_on") == "review" and (rep.vulns or rep.findings)):
        return ask(ui.red("Install anyway? [y/N] "))
    if not rep.skipped and not rep.vulns:
        marker.touch()
    return True


def _save_deps(rep, when: str) -> str:
    """Render a dependency check; save it as an install report when it found something."""
    with ui.colored():
        text = deps.render(rep, when)
    if rep.malicious or rep.findings or rep.vulns:
        v = "alert" if rep.danger() else "review"
        summary = (f"Known malware or a HIGH finding in the packages ({when})" if v == "alert" else
                   f"{len(rep.vulns)} package(s) with known vulnerabilities, {len(rep.findings)} warning(s) ({when})")
        first, _, rest = text.partition("\n")
        body = ui.h1(f"Install check ({rep.tool})") + "  " + first + "\n" + ui.h2(f"Packages {when}") + "\n" + rest
        report.save(report.build("install", body, v, summary))
        text += "\n" + ui.dim("See it in a window: sentrix report")
    return text


def cmd_after(a) -> int:
    """After an install finished: read what actually landed."""
    if _off() or not config.get("install_check") or not config.get("package_check"):
        return 0
    tool, args = a.tool, a.args
    try:
        if tool in ("npm", "pnpm", "yarn", "bun"):
            rep = deps.npm_after(_project_root(Path.cwd(), "package.json"), a.since)
        elif tool in ("pip", "pip3"):
            rep = deps.pip_after(tool, a.since)
        else:
            return 0
        if rep.packages == 0:
            return 0
        if rep.danger() or rep.findings:
            print(ui.out(_save_deps(rep, "after install")))
            if rep.danger():
                print(ui.red("sentrix: something harmful was installed. Remove it now "
                             f"({'npm uninstall' if tool != 'pip' else 'pip uninstall'} <package>) and run: sentrix sweep"))
        else:
            print(ui.dim(f"sentrix (after install): {rep.packages} package(s) checked, no malware found"
                         + (f", {len(rep.vulns)} with known vulnerabilities" if rep.vulns else "")))
    except Exception as e:
        print(ui.dim(f"sentrix: after-install check skipped ({e})"), file=sys.stderr)
    return 0


def _notify(title: str, body: str) -> None:
    try:
        subprocess.run(["notify-send", "-a", "Sentrix", title, body], timeout=10, capture_output=True)
    except (OSError, subprocess.TimeoutExpired):
        pass


def cmd_update(a) -> int:
    """Threat feeds, then sentrix itself (auto_update in the config)."""
    from . import updater
    quiet = a.quiet or a.timer
    msgs = feeds.update(verbose=not quiet)
    feeds_failed = all(m.startswith("FAIL") for m in msgs if not m.startswith("skip"))
    if a.feeds_only:
        return 1 if feeds_failed else 0
    try:
        version, tar_url, sum_url, page = updater.latest()
    except Exception as e:
        if not quiet:
            print(f"couldn't check for a new sentrix release: {e}")
        return 1 if feeds_failed else 0
    if not updater.newer(version):
        if not quiet:
            print(f"sentrix {__version__} is the latest version.")
        return 0
    config.apply_schedule()
    auto = config.get("auto_update")
    if a.check or (a.timer and not auto):
        print(f"sentrix {version} is available (you have {__version__}): {page}")
        if a.timer:
            _notify(f"Sentrix {version} is available", "Install it with: sentrix update")
        else:
            print("Install it with: sentrix update")
        return 0
    if not quiet:
        print(f"updating sentrix {__version__} -> {version} ...")
    try:
        updater.install(version, tar_url, sum_url)
    except Exception as e:
        print(f"update failed, still on {__version__}: {e}")
        if a.timer:
            _notify("Sentrix update failed", str(e)[:200])
        return 1
    print(f"sentrix {version} installed. Release notes: {page}")
    if a.timer:
        _notify(f"Sentrix updated to {version}", "Open a new terminal to use it. Notes: " + page)
    return 0


def cmd_config(a) -> int:
    if a.init:
        print(config.init(a.owner or None))
        return 0
    if a.apply_schedule:
        config.apply_schedule()
        return 0
    if not config.FILE.exists():
        config.init()
    if a.edit:
        editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or next(
            (e for e in ("gnome-text-editor", "nano", "vi") if shutil.which(e)), "vi")
        subprocess.run([editor, str(config.FILE)])
    print(ui.h1("sentrix settings") + ui.dim(f"  {config.FILE}"))
    active, _ = config.read_file()
    for section, name, default, _h in config.SETTINGS:
        if name is None:
            print(ui.h2(section))
            continue
        v = config.get(name)
        changed = name in active and active[name] != default
        mark = ui.yellow(" (changed)") if changed else ui.dim(" (default)")
        print(f"   {name:<22} {json.dumps(v)}{mark}")
    bad = config.problems()
    for b in bad:
        print(ui.red(f"   ! {b}; using the default"))
    if not bad:
        print(ui.dim("\nEdit with: sentrix config --edit   (or open the file in any editor)"))
    return 1 if bad else 0


def cmd_fix(a) -> int:
    from . import fix
    if a.undo:
        from . import autofix
        for line in autofix.undo_last(lambda t: print(f"   {t}", flush=True)):
            print("   " + line)
        return 0
    pkgs = fix.find()
    if not pkgs:
        print(ui.green("Nothing to fix: no installed package has a known security bug."))
        return 0
    actions = fix.plan(pkgs, force=a.force)
    from . import progress
    with progress.Step("Checking which ones an update can fix") as st:
        _, waiting = fix.split_waiting(actions)
        st.done(f"{len(waiting)} held back by a parent package (Sentrix will try npm overrides)" if waiting
                else "Every one can be updated")
    print(ui.h1(f"{len(pkgs)} package(s) with known security bugs") +
          ui.dim("  (bugs attackers can use, not malware)"))
    fix.show(pkgs, actions)
    if waiting:
        print(ui.h2("Held back by a parent package (no normal update reaches the fix)"))
        for place, p, by in waiting:
            print(f"   {ui.bold(p['name'])} {p['version']} in {place}" +
                  ui.dim(f"  comes through {by}; fixed in {p.get('fixed', '?')}"))
        print(ui.dim("   Sentrix forces the fixed version with an npm override, checks the project still builds "
                     "and passes its tests, and undoes it if not."))
    if not actions:
        print(ui.green("\nNothing sentrix can update right now."))
        return 0
    if a.list:
        print(ui.dim("\nRun sentrix fix (without --list) to fix them."))
        return 0
    print(ui.dim("\nEach project is backed up first (~/.local/state/sentrix/fix-backups), and after every change "
                 "Sentrix runs its build and tests; a change that breaks them is undone."))
    if a.force:
        print(ui.yellow("--force: npm may move packages to a new major version, which can change how they work "
                        "and break a project. Run its tests afterwards."))
    if not a.yes and not ask(f"Run these {len(actions)} fix(es)? Type y and press Enter [y/N] "):
        print(ui.yellow("Nothing changed: the fixes only run when you answer y."))
        return 0
    import contextlib
    import io

    class Tee(io.TextIOBase):
        """Print as usual and keep a copy for the saved report."""
        def __init__(self, out):
            self.out, self.buf = out, []

        def write(self, s):
            self.out.write(s)
            self.out.flush()
            self.buf.append(s)
            return len(s)

        def flush(self):
            self.out.flush()

    tee = Tee(sys.stdout)
    with contextlib.redirect_stdout(tee):
        results = fix.run(actions, ask)
        for line in results:
            print("   " + line)
        fixed, now = fix.recheck(pkgs)
    log = [l for l in ui.strip("".join(tee.buf)).splitlines() if l.strip()]
    print(ui.green(f"\nFixed {fixed} of {len(pkgs)}.") + ("" if now else ui.green(" Nothing left to fix.")))
    blocks = fix.leftovers(now) if now else []
    if now:
        print(ui.yellow(f"Still open ({len(now)}):"))
        for block in blocks:
            print("   " + block)
    with ui.colored():
        body = [ui.h1(f"Fix  {time.strftime('%a %d %b %H:%M')}"),
                ui.dim("Major versions allowed" if a.force else "Safe updates and overrides only"),
                ui.h2("What was done")]
        body += [f"   {ui.green(l) if l.endswith(': done') or ': done;' in l else l}" for l in results]
        if blocks:
            body.append(ui.h2("Still open"))
            for b in blocks:
                first, _, rest = b.partition("\n")
                body.append(ui.yellow(f"   {first}"))
                if rest.strip():
                    body.append(ui.dim(f"      {rest.strip()}"))
        body.append(ui.h2("Step by step"))
        body += [ui.dim(f"   {l.strip()}") for l in log if not l.strip().startswith("[")][:400]
        body.append(ui.h2("Verdict"))
        body.append((ui.green if not now else ui.yellow)(f"   Fixed {fixed} of {len(pkgs)}." +
                                                         (f" {len(now)} still open." if now else " Nothing left to fix.")))
    verdict = "clear" if not now else "review" if fixed else "alert"
    report.save(report.build("fix", "\n".join(body), verdict,
                             f"Fixed {fixed} of {len(pkgs)}" + (f"; {len(now)} still open" if now else "; nothing left"),
                             [], [b.split("\n")[0] for b in blocks]))
    if now and not a.force and any(p["ecosystem"] == "npm" and p.get("fixed") for g in actions if g["kind"] == "npm"
                                   for p in g["pkgs"]):
            print(ui.dim("\n   To try the major-version updates too: sentrix fix --force (or tick the box in the app).\n"
                         "   Every change is checked against the project's build and tests and undone if it breaks;\n"
                         "   the original files are in ~/.local/state/sentrix/fix-backups."))
    return 0 if not now else 1


KIND_LABEL = {"boot": "login  ", "sweep": "sweep  ", "clone": "clone  ", "install": "install", "scan": "scan   "}


def _pick(number: int | None, path: str | None = None) -> Path | None:
    if path:
        return Path(path).expanduser()
    rows = report.all_reports()
    if not rows:
        print("No reports yet. They're saved after each login check, sweep, clone and install check.")
        return None
    n = number or 1
    if not 1 <= n <= len(rows):
        print(f"There are {len(rows)} reports; pick a number from: sentrix reports")
        return None
    return rows[n - 1][2]


def cmd_reports(a) -> int:
    kinds = [k for k in ("boot", "sweep", "clone", "install") if getattr(a, k)]
    rows = report.all_reports(kinds or None)
    if not rows:
        print("No reports yet. They're saved after each login check, sweep, clone and install check.")
        return 0
    if a.number:
        if not 1 <= a.number <= len(rows):
            print(f"There are {len(rows)} reports; pick a number from sentrix reports.")
            return 1
        print(report.load(rows[a.number - 1][2])["text"])
        return 0
    shown = rows if a.all else rows[:15]
    print(ui.h1("Saved reports") + ui.dim(f"  {len(rows)} in total, newest first"))
    for i, (t, kind, p) in enumerate(shown, 1):
        try:
            r = report.load(p)
        except (OSError, ValueError):
            continue
        when = time.strftime("%a %d %b %H:%M", time.localtime(t))
        if r["verdict"] == "alert":
            line = ui.red(f"{len(r['alerts']) or 1} to check: ") + (r["alerts"][0] if r["alerts"] else r["summary"])[:70]
        elif r["verdict"] == "review":
            line = ui.yellow(r["summary"][:80] if kind in ("clone", "install", "scan") else f"OK, {len(r['notes'])} note(s)")
        else:
            line = ui.green("all clear" if kind in ("boot", "sweep") else r["summary"][:80])
        print(f"  {i:>3}  {when}  {KIND_LABEL.get(kind, kind)}  {line}")
    print(ui.dim("\nOpen one in a window: sentrix report <number>   As text: sentrix reports <number>" +
                 ("" if a.all or len(rows) <= 15 else f"\nAll {len(rows)}: sentrix reports --all")))
    return 0


def cmd_report(a) -> int:
    """Open a saved report in the report window (or print it without a desktop)."""
    if a.target and not a.target.isdigit():
        path = _pick(None, a.target)
    else:
        path = _pick(int(a.target) if a.target else None)
    if path is None:
        return 1
    if not path.exists():
        print(f"No report at {path}")
        return 1
    if not a.text and report.has_display():
        report.run_window_with_gtk(sys.argv[1:])
    if a.text or not report.can_show_window():
        if not a.text:
            print(ui.dim("(no desktop or GTK 4 here, so as text)"))
        print(report.load(path)["text"])
        return 0
    from . import viewer
    return viewer.main(["sentrix-viewer", str(path)])


def _app_check() -> int:
    """`sentrix app --check`: why the app window might not open, and the fix."""
    import platform
    problems: list[str] = []
    ok = lambda t: print(ui.green("  ok    ") + t)
    bad = lambda t, fix: (print(ui.red("  FAIL  ") + t), problems.append(fix))
    note = lambda t: print(ui.yellow("  note  ") + t)
    osr = {}
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            k, _, v = line.partition("=")
            osr[k] = v.strip('"')
    except OSError:
        pass
    like = (osr.get("ID", "") + " " + osr.get("ID_LIKE", "")).lower()
    install = ("sudo apt install python3-gi python3-gi-cairo gir1.2-gtk-4.0" if any(x in like for x in ("debian", "ubuntu")) else
               "sudo dnf install python3-gobject gtk4" if any(x in like for x in ("fedora", "rhel")) else
               "sudo pacman -S python-gobject python-cairo gtk4" if "arch" in like else
               "sudo zypper install python3-gobject python3-gobject-cairo typelib-1_0-Gtk-4_0" if "suse" in like else
               "install PyGObject and GTK 4 from your distribution")
    print(ui.h1("Sentrix app check") + ui.dim(f"  {osr.get('PRETTY_NAME', platform.system())}, {platform.machine()}"))
    print(f"  Sentrix {__version__}, Python {platform.python_version()} ({sys.executable})")
    env = {k: os.environ.get(k, "") for k in ("XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "WAYLAND_DISPLAY", "DISPLAY",
                                               "DBUS_SESSION_BUS_ADDRESS")}
    print(ui.dim("  " + "  ".join(f"{k}={v or '-'}" for k, v in env.items() if k != "DBUS_SESSION_BUS_ADDRESS")))
    if env["WAYLAND_DISPLAY"] or env["DISPLAY"]:
        ok("a desktop session to draw the window on")
    else:
        bad("no desktop session (WAYLAND_DISPLAY and DISPLAY are empty: over SSH, or a text console?)",
            "run it from a terminal inside the desktop, not over SSH")
    try:
        import gi
        ok(f"PyGObject {getattr(gi, '__version__', '?')}")
        try:
            gi.require_version("Gtk", "4.0")
            from gi.repository import Gtk
            v = (Gtk.get_major_version(), Gtk.get_minor_version(), Gtk.get_micro_version())
            ok(f"GTK {v[0]}.{v[1]}.{v[2]}")
            if v[1] < 10:
                note(f"GTK 4.{v[1]} is older than 4.10: the app uses older-style dialogs, which is fine")
            try:
                gi.require_foreign("cairo")
                ok("cairo drawing (the shield and the scan radar)")
            except (ImportError, ValueError, AttributeError):
                cairo_pkg = ("python3-gi-cairo" if any(x in like for x in ("debian", "ubuntu")) else
                             "python-cairo" if "arch" in like else "python3-gobject-cairo" if "suse" in like
                             else "the PyGObject cairo package")
                note(f"no cairo drawing for Python: the app shows plain icons instead of the shield and radar. "
                     f"For the full look: sudo apt install {cairo_pkg}" if "debian" in like or "ubuntu" in like else
                     f"no cairo drawing for Python: the app shows plain icons instead of the shield and radar "
                     f"(install {cairo_pkg} for the full look)")
            if env["WAYLAND_DISPLAY"] or env["DISPLAY"]:
                if Gtk.init_check() if hasattr(Gtk, "init_check") else True:
                    from gi.repository import Gdk
                    ok("GTK can open the display") if Gdk.Display.get_default() else bad(
                        "GTK can't open the display", "check DISPLAY / WAYLAND_DISPLAY, or log out and back in")
                else:
                    bad("GTK can't open the display", "check DISPLAY / WAYLAND_DISPLAY, or log out and back in")
        except (ValueError, ImportError) as e:
            other = report.gtk_python()
            if other:
                note(f"this Python ({sys.executable}) can't load GTK 4, but {other} can: the app starts with that one "
                     "automatically")
            else:
                bad(f"GTK 4 for Python is missing ({e})", install)
    except ImportError:
        other = report.gtk_python()
        if other:
            note(f"this Python ({sys.executable}) has no PyGObject, but {other} does: the app starts with that one "
                 "automatically (a conda/pyenv/brew python3 comes first on your PATH)")
        else:
            bad(f"PyGObject (python3-gi) is missing for {sys.executable}", install)
    data = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share"))
    desk = data / "applications" / f"{report.APP_ID}.desktop"
    svc = data / "dbus-1" / "services" / f"{report.APP_ID}.service"
    for f, what in ((desk, "app-grid entry"), (svc, "D-Bus service (lets a click on the icon or a notification start it)")):
        if f.exists():
            ok(f"{what}: {str(f).replace(str(Path.home()), '~')}")
        else:
            bad(f"{what} is missing", "run the installer again: ~/.local/share/sentrix/app/current/install.sh")
    exe = Path.home() / ".local/bin/sentrix"
    ok("~/.local/bin/sentrix") if exe.exists() else bad("~/.local/bin/sentrix is missing", "run the installer again")
    if shutil.which("gdbus") and env["DBUS_SESSION_BUS_ADDRESS"]:
        r = subprocess.run(["gdbus", "call", "--session", "--dest", "org.freedesktop.DBus", "--object-path",
                            "/org/freedesktop/DBus", "--method", "org.freedesktop.DBus.ListActivatableNames"],
                           capture_output=True, text=True, timeout=10)
        if report.APP_ID in r.stdout:
            ok("the session bus knows how to start the app")
        else:
            bad("the session bus doesn't know the app yet (installed during this login)",
                "log out and back in once, or start it from a terminal with: sentrix app")
    print()
    if problems:
        print(ui.red("To fix:"))
        for pr in dict.fromkeys(problems):
            print("  " + pr)
        print(ui.dim("\nThen run: sentrix app   (errors show in the terminal)"))
        return 1
    print(ui.green("Everything the app needs is here.") + ui.dim("  If it still doesn't open, run `sentrix app` in a "
                                                                 "terminal: any error is printed there."))
    return 0


def _open_app() -> int:
    if report.has_display():
        report.run_window_with_gtk(sys.argv[1:])  # restarts with the system Python if needed
    if not report.can_show_window():
        print("The Sentrix app can't open: " + report.why_no_window())
        return 1
    from . import viewer
    return viewer.main(["sentrix-app", "--home"])


def cmd_viewer(a) -> int:
    from . import viewer
    return viewer.main(["sentrix-viewer", *a.args])


def cmd_uninstall(a) -> int:
    script = Path(__file__).resolve().parent.parent / "uninstall.sh"
    if not ask("Remove sentrix (hooks, timers, command)? Reports and settings are kept. [y/N] "):
        return 1
    return subprocess.run(["bash", str(script)]).returncode


def cmd_sweep(a) -> int:
    if a.last:
        r = sweep.latest()
        print(report.load(r)["text"] if r else "No sweep yet. Run: sentrix sweep")
        return 0
    if a.update or (feeds.age_days() or 99) > 2:
        feeds.update(verbose=not a.notify)
    if not a.notify:
        print(ui.dim("sentrix: sweeping the system (a few minutes; nothing is changed) ..."))
    text, alerts, summary, path = sweep.sweep(a.only.split(",") if a.only else None, deep=a.deep or a.admin,
                                              admin=a.admin)
    if a.notify:
        if alerts or config.get("notify_all_clear"):
            title = "Sentrix sweep: problems found" if alerts else "Sentrix sweep: no malware"
            report.notify(title, summary, path, urgent=bool(alerts), tag="sweep")
    else:
        print(ui.out(text))
    return 1 if alerts else 0


def cmd_guard(a) -> int:
    """Called by the shell wrappers: exit 0 to go on, 1 to stop."""
    if _off() or not config.get("install_check"):
        return 0
    tool, args = a.tool, a.args
    try:
        if tool in ("npm", "pnpm", "yarn", "bun"):
            sub = args[0] if args else ("install" if tool == "yarn" else "")
            if sub not in ("install", "i", "add", "ci", "isntall", "in"):
                return 0
            pkgs = [x for x in args[1:] if not x.startswith("-")]
            urls = [x for x in pkgs if re.match(r"(https?://|git(\+\w+)?://|github:|git@)", x) or re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", x)]
            for u in urls:
                u2 = re.sub(r"^github:", "https://github.com/", re.sub(r"^git\+", "", u)).split("#")[0]
                if re.match(r"^[\w.-]+/[\w.-]+$", u2):
                    u2 = f"https://github.com/{u2}"
                s = scan_url(u2, kind="install")
                if s and s.verdict() == "danger" and not ask(ui.red("Install anyway? [y/N] ")):
                    return 1
            names = [re.sub(r"(?<=.)@[^/]*$", "", x) for x in pkgs if x not in urls and not x.startswith((".", "/", "file:"))]
            if names and not _guard_names(names, "npm"):
                return 1
            project = _project_root(Path.cwd(), "package.json")
            if not pkgs or any(x.startswith((".", "/", "file:")) for x in pkgs):
                if not _guard_local(project):
                    return 1
            # layer 2: every package the install pulls in
            dep_args = ["install"] + [x for x in pkgs if x not in urls] + [x for x in args[1:] if x in ("-g", "--global")]
            return 0 if _layer2(lambda: deps.npm_before(project, dep_args, tool), _deps_key(project, dep_args)) else 1
        if tool in ("pip", "pip3", "uv", "pipx"):
            original = list(args)
            if tool == "uv":
                if args[:2] != ["pip", "install"] and (not args or args[0] != "add"):
                    return 0
                args = args[2:] if args[:1] == ["pip"] else args[1:]
            else:
                if not args or args[0] != "install":
                    return 0
                args = args[1:]
            i = 0
            local: list[Path] = []
            names: list[str] = []
            while i < len(args):
                x = args[i]
                if x in ("-r", "--requirement", "-c", "--constraint") and i + 1 < len(args):
                    sc = Scan(Path.cwd())
                    sc._requirements(Path(args[i + 1]))
                    bad = [f for f in sc.findings if f.severity != LOW]
                    for f in bad:
                        print(ui.yellow(f"sentrix: {args[i + 1]}:{f.line}: {f.what}: {f.snippet}"))
                    if any(f.severity == HIGH for f in bad) and not ask(ui.red("Install anyway? [y/N] ")):
                        return 1
                    i += 2
                    continue
                if x in ("-e", "--editable") and i + 1 < len(args):
                    x = args[i + 1]
                    i += 1
                if x.startswith("-"):
                    i += 1
                    continue
                if re.match(r"git\+|https?://.*\.git|https?://github\.com/", x):
                    u = re.sub(r"^git\+", "", x).split("@")[0] if x.startswith("git+") else x
                    u = re.sub(r"#.*$", "", u)
                    if "github.com" in u or u.endswith(".git"):
                        s = scan_url(u, kind="install")
                        if s and s.verdict() == "danger" and not ask(ui.red("Install anyway? [y/N] ")):
                            return 1
                elif os.path.isdir(x):
                    local.append(Path(x).resolve())
                elif not os.path.exists(x):
                    names.append(re.split(r"[<>=!~\[;@ ]", x, maxsplit=1)[0])
                i += 1
            if names and not _guard_names(names, "pypi"):
                return 1
            for p in local:
                if not _guard_local(_project_root(p, None) if (p / ".git").exists() else p):
                    return 1
            if tool in ("pip", "pip3") and original[:1] == ["install"]:
                return 0 if _layer2(lambda: deps.pip_before(tool, original), _deps_key(Path.cwd(), original)) else 1
            if names:  # uv/pipx: no dry-run report, so check the names
                try:
                    mal = osv.malicious_by_name([("pypi", n) for n in names])
                except Exception:
                    mal = {}
                for n, ids in mal.items():
                    print(ui.yellow(f"sentrix: {n} has had a malicious release ({', '.join(ids[:2])}); "
                                    "check the version you get"))
            return 0
        if tool == "make":
            if "install" in args:
                return 0 if _guard_local(_project_root(Path.cwd(), "Makefile")) else 1
            return 0
        if tool == "cargo":
            if args[:1] == ["install"] and "--path" in args:
                i = args.index("--path") + 1
                return 0 if i < len(args) and _guard_local(Path(args[i]).resolve()) or i >= len(args) else 1
            if args[:1] == ["install"] and "--git" in args:
                u = args[args.index("--git") + 1] if args.index("--git") + 1 < len(args) else ""
                s = scan_url(u, kind="install") if u else None
                if s and s.verdict() == "danger" and not ask(ui.red("Install anyway? [y/N] ")):
                    return 1
            return 0
    except KeyboardInterrupt:
        return 1
    except Exception as e:  # never break the user's real command because of a sentrix bug
        print(ui.dim(f"sentrix: check skipped ({e})"), file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["viewer"]:
        # started by D-Bus activation as `sentrix viewer --gapplication-service`;
        # GLib reads these options, not argparse
        report.run_window_with_gtk(argv)
        from . import viewer
        return viewer.main(["sentrix-viewer", *argv[1:]])
    p = argparse.ArgumentParser(prog="sentrix", description=__doc__)
    p.add_argument("--version", action="version", version=f"sentrix {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("boot", help="what happened to this laptop since the last check")
    b.add_argument("--days", type=float, help="look back this many days instead of since the last check")
    b.add_argument("--last", action="store_true", help="show the last report again")
    b.add_argument("--notify", action="store_true", help="send a desktop notification instead of printing")
    b.add_argument("--delay", type=float, default=0, help=argparse.SUPPRESS)
    b.add_argument("--no-save", action="store_true", help="don't save this as the new baseline")
    b.set_defaults(fn=cmd_boot)

    s = sub.add_parser("scan", help="check a folder, a git URL or a GitHub owner/repo for malware")
    s.add_argument("target", nargs="?", help="folder (default: current), URL, or owner/repo")
    s.add_argument("--all", action="store_true", help="also show low-level notes")
    s.add_argument("--json", action="store_true")
    s.add_argument("--after-clone", action="store_true", help=argparse.SUPPRESS)
    s.add_argument("--yes", action="store_true", help=argparse.SUPPRESS)
    s.set_defaults(fn=cmd_scan)

    g = sub.add_parser("guard", help=argparse.SUPPRESS)
    g.add_argument("tool")
    g.add_argument("args", nargs=argparse.REMAINDER)
    g.set_defaults(fn=cmd_guard)

    u = sub.add_parser("update", help="refresh threat feeds and update sentrix (runs daily by itself)")
    u.add_argument("--check", action="store_true", help="only say whether a new release exists")
    u.add_argument("--feeds-only", action="store_true", help="refresh the threat feeds, not sentrix itself")
    u.add_argument("--quiet", action="store_true")
    u.add_argument("--timer", action="store_true", help=argparse.SUPPRESS)
    u.set_defaults(fn=cmd_update)

    c = sub.add_parser("config", help="show your settings and where to change them")
    c.add_argument("--edit", action="store_true", help="open the settings file in an editor")
    c.add_argument("--init", action="store_true", help=argparse.SUPPRESS)
    c.add_argument("--owner", help=argparse.SUPPRESS)
    c.add_argument("--apply-schedule", action="store_true", help=argparse.SUPPRESS)
    c.set_defaults(fn=cmd_config)

    fx = sub.add_parser("fix", help="show installed packages with known security bugs and update them")
    fx.add_argument("--list", action="store_true", help="only show them and the commands, change nothing")
    fx.add_argument("--yes", action="store_true", help="don't ask before running the fixes")
    fx.add_argument("--undo", action="store_true", help="put back what the last fix changed (from its backup)")
    fx.add_argument("--force", action="store_true",
                    help="also do npm updates that need a new major version (can break a project)")
    fx.set_defaults(fn=cmd_fix)

    ro = sub.add_parser("report", help="open the newest report (or one from the list) in a window")
    ro.add_argument("target", nargs="?", help="number from `sentrix reports`, or a report file")
    ro.add_argument("--last", action="store_true", help="the newest report (the default)")
    ro.add_argument("--text", action="store_true", help="print it in the terminal instead")
    ro.set_defaults(fn=cmd_report)

    ap = sub.add_parser("app", help="open the Sentrix app: status, scans, activity and reports")
    ap.add_argument("--check", action="store_true", help="check why the app window doesn't open, and how to fix it")
    ap.set_defaults(fn=lambda a: _app_check() if a.check else _open_app())

    vw = sub.add_parser("viewer", help=argparse.SUPPRESS)
    vw.add_argument("args", nargs=argparse.REMAINDER)
    vw.set_defaults(fn=cmd_viewer)

    rp = sub.add_parser("reports", help="list saved reports (login, sweep, clone, install), or print one")
    rp.add_argument("number", nargs="?", type=int, help="print this report (number from the list)")
    rp.add_argument("--boot", action="store_true", help="only login (boot) reports")
    rp.add_argument("--sweep", action="store_true", help="only sweep reports")
    rp.add_argument("--clone", action="store_true", help="only clone checks")
    rp.add_argument("--install", action="store_true", help="only install checks")
    rp.add_argument("--all", action="store_true", help="list every saved report, not just the latest 15")
    rp.set_defaults(fn=cmd_reports)

    un = sub.add_parser("uninstall", help="remove sentrix (keeps reports and settings)")
    un.set_defaults(fn=cmd_uninstall)

    w = sub.add_parser("sweep", help="check everything already installed for malware and known bugs")
    w.add_argument("--last", action="store_true", help="show the last sweep report")
    w.add_argument("--update", action="store_true", help="refresh the threat feeds first")
    w.add_argument("--only", help="comma list: updates,packages,network,processes,startup,integrity,files")
    w.add_argument("--deep", action="store_true",
                   help="full scan: ClamAV on every file on every drive, YARA on home and system folders, "
                        "and every program running in memory (can take an hour)")
    w.add_argument("--admin", action="store_true",
                   help="with --deep: ask for your password (pkexec) so files and processes only root can read are "
                        "checked too")

    rs = sub.add_parser("rootscan", help=argparse.SUPPRESS)
    rs.add_argument("--home", required=True)
    rs.add_argument("--rules")
    rs.add_argument("--skip")
    rs.add_argument("--clamav", action="store_true")
    rs.add_argument("--yara", action="store_true")
    rs.add_argument("--since", type=float)
    rs.set_defaults(fn=lambda a: sweep.root_scan(a.home, a.rules, a.skip, a.clamav, a.yara, a.since))
    w.add_argument("--notify", action="store_true", help=argparse.SUPPRESS)
    w.set_defaults(fn=cmd_sweep)

    af = sub.add_parser("after", help=argparse.SUPPRESS)
    af.add_argument("tool")
    af.add_argument("--since", type=float, required=True)
    af.add_argument("args", nargs=argparse.REMAINDER)
    af.set_defaults(fn=cmd_after)

    a = p.parse_args(argv)
    if a.cmd in ("guard", "after") and a.args[:1] == ["--"]:
        a.args = a.args[1:]
    try:
        return a.fn(a)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
