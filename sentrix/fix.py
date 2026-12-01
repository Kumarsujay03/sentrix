"""`sentrix fix`: show every installed package with a known security bug,
what the bug is, and fix them: one command per project or environment,
run only after you say yes, each through sentrix's own install check.
"""
from __future__ import annotations

import functools
import json
import os
import re
import shlex
import shutil
import subprocess
import time
from pathlib import Path

from . import deps, progress, ui
from .bootaudit import STATE

HOME = str(Path.home())
SEV = {"critical": 0, "high": 1, "moderate": 2, "medium": 2, "low": 3}


def _full(p: str) -> str:
    return p.replace("~", HOME, 1) if p.startswith("~") else p


def _short(p: str) -> str:
    return p.replace(HOME, "~", 1)


def find() -> list[dict]:
    """Look everything up again (fresh from OSV) and return the vulnerable packages."""
    from .sweep import Sweep
    with progress.Step("Checking installed packages for known security bugs") as st:
        sw = Sweep()
        sw.step = st
        sw.language_packages()
        try:
            data = json.loads((STATE / "vulns.json").read_text())
        except (OSError, ValueError):
            data = {"packages": []}
        n = len(data["packages"])
        st.done(f"{n} package(s) with known security bugs" if n else "No installed package has a known security bug")
    return data["packages"]


def plan(pkgs: list[dict], force: bool = False) -> list[dict]:
    """Group the fixes: one action per project or environment."""
    groups: dict[tuple, dict] = {}
    for p in pkgs:
        for where in p["where"]:
            fixed = (p.get("fixed") or "").split(",")[0].strip()
            if p["ecosystem"] == "npm" and where == "npm global":
                key = ("npm-global", p["name"])
                g = groups.setdefault(key, {"kind": "npm-global", "place": "global npm packages", "pkgs": [],
                                            "cmd": ["npm", "install", "-g", f"{p['name']}@latest"], "cwd": None})
            elif p["ecosystem"] == "npm":
                path = _full(where)
                key = ("npm", path)
                g = groups.setdefault(key, {"kind": "npm", "place": _short(path), "pkgs": [],
                                            "cmd": ["npm", "audit", "fix", *(["--force"] if force else [])],
                                            "cwd": path})
            elif p["ecosystem"] == "PyPI" and "site-packages" in where:
                env = re.sub(r"/lib/python[^/]+/site-packages$", "", _full(where))
                user = env.startswith(os.path.join(HOME, ".local"))
                key = ("pip", env)
                g = groups.setdefault(key, {"kind": "pip-user" if user else "pip", "place": _short(env), "pkgs": [],
                                            "cmd": None, "cwd": None, "specs": []})
                g["specs"].append(f"{p['name']}>={fixed}" if fixed else p["name"])
                pip = os.path.join(env, "bin", "pip")
                if user:
                    g["cmd"] = ["python3", "-m", "pip", "install", "--user", "-U", *g["specs"]]
                else:
                    g["cmd"] = [pip, "install", "-U", *g["specs"]]
            elif p["ecosystem"] == "crates.io":
                key = ("cargo", p["name"])
                g = groups.setdefault(key, {"kind": "cargo", "place": "cargo install", "pkgs": [],
                                            "cmd": ["cargo", "install", p["name"]], "cwd": None})
            else:
                continue
            g["pkgs"].append(p)
    order = sorted(groups.values(), key=lambda g: min(SEV.get(p.get("severity"), 4) for p in g["pkgs"]))
    return order


def show(pkgs: list[dict], actions: list[dict]) -> None:
    for g in actions:
        print(ui.h2(g["place"]))
        for p in sorted(g["pkgs"], key=lambda p: SEV.get(p["severity"], 4)):
            sev = p["severity"]
            col = ui.red if sev == "critical" or p.get("exploited") else ui.yellow if sev == "high" else ui.dim
            tag = " ACTIVELY EXPLOITED" if p.get("exploited") else ""
            to = f" -> {p['fixed'].split(',')[0].strip()}" if p.get("fixed") else " (no fixed version yet)"
            print(f"   {ui.bold(p['name'])} {p['version']}{to}  " + col(f"[{sev}{tag}]"))
            if p.get("summary"):
                text = p["summary"] if len(p["summary"]) <= 100 else p["summary"][:99].rsplit(" ", 1)[0] + " ..."
                print(ui.dim(f"      {text}"))
        print(ui.dim("   fix: " + " ".join(_short(c) if c.startswith(HOME) else shlex.quote(c) for c in g["cmd"])
                     + (f"   (in {g['place']})" if g["cwd"] else "")))


def run(actions: list[dict], ask) -> list[str]:
    """Run each fix (after the install check), return a line per action."""
    results = []
    for i, g in enumerate(actions, 1):
        label = f"[{i}/{len(actions)}] {g['place']}"
        if g["kind"] == "pip-user":
            results.append(f"{label}: skipped. Packages installed with pip --user can't be updated safely on "
                           f"Ubuntu (pip refuses). Reinstall the tool with pipx, or update it by hand.")
            continue
        if g["kind"] == "npm" and not (Path(g["cwd"]) / "package.json").exists():
            results.append(f"{label}: skipped, the project has no package.json any more")
            continue
        if g["kind"] == "npm":
            # back up, update, prove it still builds/tests, override what a parent
            # pins, roll back whatever broke it (autofix.py)
            from . import autofix
            proj = autofix.NpmProject(Path(g["cwd"]), lambda t: print(f"   {t}", flush=True))
            for line in proj.fix(g["pkgs"], "--force" in g["cmd"]):
                results.append(f"{label}: {line.split(': ', 1)[1] if ': ' in line else line}")
            continue
        if not shutil.which(g["cmd"][0]) and not os.path.exists(g["cmd"][0]):
            results.append(f"{label}: skipped, {g['cmd'][0]} isn't installed")
            continue
        # layer 2: check what pip is about to download before anything runs
        if g["kind"] == "pip":
            rep = deps.pip_before(g["cmd"][0], ["install", *g["cmd"][2:]])
            if rep.danger():
                print(deps.render(rep, "before fix"))
                if not ask(ui.red(f"{g['place']}: the update itself looks dangerous. Install anyway? [y/N] ")):
                    results.append(f"{label}: stopped, the new versions failed sentrix's check")
                    continue
        if g["kind"] == "pip":
            from . import autofix
            start = time.time()
            line = autofix.fix_pip_env(g["cmd"][0], g["specs"], g["place"], lambda t: print(f"   {t}", flush=True))
            after = deps.pip_after(g["cmd"][0], start)
            if after.danger():
                print(deps.render(after, "after fix"))
            results.append(f"{label}: {line.split(': ', 1)[1]}")
            continue
        start = time.time()
        with progress.Step(f"Fixing {g['place']}", detail=" ".join(g["cmd"][:4])) as st:
            r = subprocess.run(g["cmd"], cwd=g["cwd"], capture_output=True, text=True, timeout=1800)
            if r.returncode == 0:
                st.done(f"Fixed {g['place']}")
            elif g["kind"] == "npm":
                st.done(f"Updated what npm could in {g['place']}")
            else:
                st.fail(f"Couldn't fix {g['place']}")
        if r.returncode != 0 and g["kind"] == "npm":
            # npm audit fix exits non-zero while anything is left, even after updating
            # what it could; the re-check shows what's left and why
            errors = _npm_errors(r.stdout + r.stderr)
            results.append(f"{label}: updated what npm could" +
                           (f" (npm: {errors})" if errors else "") + "; the re-check below shows what's left")
            continue
        if r.returncode != 0:
            tail = [l for l in (r.stderr or r.stdout).strip().splitlines() if "WARN" not in l][-3:]
            hint = ""
            if any("EACCES" in t or "permission denied" in t.lower() for t in tail):
                hint = " (needs admin rights: run the command with sudo yourself)"
            results.append(f"{label}: failed{hint}: " + " | ".join(t.strip() for t in tail)[:300])
            continue
        # read what the update installed
        after = deps.npm_after(Path(g["cwd"]), start) if g["kind"] == "npm" else \
            deps.pip_after(g["cmd"][0], start) if g["kind"] == "pip" else None
        if after is not None and after.danger():
            print(deps.render(after, "after fix"))
        results.append(f"{label}: done")
    return results


def _npm_errors(out: str) -> str:
    """The real reason from npm's output, not its warnings."""
    lines = [l.strip() for l in out.splitlines()]
    if any("ERESOLVE" in l for l in lines):
        peer = next((re.sub(r"^npm (error|ERR!|WARN)\s*", "", l).strip() for l in lines if " peer " in l), "")
        return "version conflict between packages" + (f": {peer}" if peer else "")
    errs = [re.sub(r"^npm (error|ERR!)\s*", "", l).strip() for l in lines
            if l.startswith(("npm error", "npm ERR!")) and l.replace("npm error", "").strip()]
    return " | ".join(errs[:2])[:200]


def _vt(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


@functools.lru_cache(maxsize=None)
def _npm_view(spec: str, field: str):
    try:
        out = subprocess.run(["npm", "view", spec, field, "--json"], capture_output=True, text=True, timeout=30).stdout
        return json.loads(out) if out.strip() else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


@functools.lru_cache(maxsize=None)
def _chain(project: str, name: str, version: str) -> tuple:
    """The dependency path from the project down to name@version: [(pkg, ver), ...]."""
    try:
        out = subprocess.run(["npm", "ls", name, "--json", "--all"], cwd=_full(project), capture_output=True,
                             text=True, timeout=60).stdout
        tree = json.loads(out or "{}")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []

    def walk(node: dict, path: list) -> list | None:
        for n, info in (node.get("dependencies") or {}).items():
            here = path + [(n, info.get("version", ""))]
            if n == name and info.get("version") == version:
                return here
            found = walk(info, here)
            if found:
                return found
        return None

    return tuple(walk(tree, []) or [])


def blocked(project: str, name: str, version: str, fixed: str, depth: int = 0) -> str | None:
    """If no update can reach the fixed version (the package that needs it
    doesn't allow it, not even in its own latest release), say who holds it."""
    if not fixed:
        return None
    chain = _chain(project, name, version)
    if len(chain) < 2:
        return None  # a direct dependency: the project itself can update it
    parent, pver = chain[-2]
    want = _vt(fixed.split(",")[0])

    def allows(spec: str) -> bool | None:
        rng = _npm_view(spec, f"dependencies.{name}")
        if not isinstance(rng, str):
            return None
        ok = _npm_view(f"{name}@{rng}", "version")
        ok = ok if isinstance(ok, list) else [ok] if ok else []
        return any(_vt(v) >= want for v in ok)

    now = allows(f"{parent}@{pver}")
    if now is None or now:
        return None  # unknown, or the installed parent already allows the fix
    if not allows(parent):
        return " -> ".join(n for n, _ in chain[:-1])  # not even the parent's latest release allows it
    # a newer parent would allow it: is the parent itself free to update?
    latest = _npm_view(parent, "version")
    if isinstance(latest, str) and depth < 4:
        return blocked(project, parent, pver, latest, depth + 1)
    return None


def recheck(before: list[dict]) -> tuple[int, list[dict]]:
    """(how many of `before` are fixed everywhere, what is still open now)"""
    now = find()
    left = {(p["name"], p["version"], w) for p in now for w in p["where"]}
    fixed = sum(1 for p in before if not any((p["name"], p["version"], w) in left for w in p["where"]))
    return fixed, now


def root_cause(project: str, name: str, version: str) -> tuple[str, str] | None:
    """(the package the project itself lists that brings name@version in, a note
    if that package looks abandoned: no release in two years)."""
    chain = _chain(project, name, version)
    if len(chain) < 2:
        return None
    top = chain[0][0]
    note = ""
    modified = _npm_view(top, "time.modified")
    if isinstance(modified, str):
        try:
            import datetime as dt
            when = dt.datetime.fromisoformat(modified.replace("Z", "+00:00"))
            if (dt.datetime.now(dt.timezone.utc) - when).days > 730:
                note = f"no release since {when:%B %Y}, so it looks abandoned"
        except ValueError:
            pass
    return top, note


def leftovers(now: list[dict]) -> list[str]:
    """What's still open and why, one short block per project (or per cause)."""
    by_place: dict[str, list[dict]] = {}
    for p in now:
        for w in p["where"]:
            place = _short(re.sub(r"/lib/python[^/]+/site-packages$", "", _full(w)))
            by_place.setdefault(place, []).append(p)
    out = []
    for place, ps in by_place.items():
        if ps[0]["ecosystem"] == "npm":
            # bugs that all come from one abandoned package the project uses: name it
            from_dead: dict[tuple[str, str], list[str]] = {}
            for p in ps:
                rc = root_cause(place, p["name"], p["version"])
                if rc and rc[1]:
                    from_dead.setdefault(rc, []).append(p["name"])
            for (top, note), pnames in sorted(from_dead.items(), key=lambda kv: -len(kv[1])):
                uniq = sorted(set(pnames))
                out.append(f"{place}: {', '.join(uniq)}\n      these come from {top} ({note}). No update reaches "
                           f"them; the fix is to replace or remove {top} in this project. That's a code change, "
                           f"so Sentrix leaves it to you")
                ps = [p for p in ps if p["name"] not in uniq]
            if not ps:
                continue
        names = ", ".join(f"{p['name']} {p['version']}" for p in ps)
        if all(not p.get("fixed") for p in ps):
            why = "no fixed version has been released yet; the weekly sweep will tell you when there is"
        elif ps[0]["ecosystem"] == "npm":
            holders = sorted({b for p in ps if (b := blocked(place, p["name"], p["version"], p.get("fixed", "")))})
            if holders and all(blocked(place, p["name"], p["version"], p.get("fixed", "")) for p in ps):
                why = (f"they come through {'; '.join(holders)}, and forcing the fixed version broke the project's "
                       f"build or tests, so it was left as it was")
            else:
                why = ("these need a new major version, and with it the project's build or tests failed, so Sentrix "
                       "kept the old one (or tick 'Also allow major versions' if you haven't)")
        else:
            why = "pip couldn't move them without breaking another package, so they were left as they were"
        out.append(f"{place}: {names}\n      {why}")
    return out


def split_waiting(actions: list[dict]) -> tuple[list[dict], list[tuple[str, dict, str]]]:
    """Take out npm packages no update can fix yet (blocked upstream)."""
    run_, waiting = [], []
    for g in actions:
        if g["kind"] == "npm":
            keep = []
            for p in g["pkgs"]:
                b = blocked(g["place"], p["name"], p["version"], p.get("fixed", ""))
                if b:
                    waiting.append((g["place"], p, b))
                else:
                    keep.append(p)
            if not keep:
                continue
            g = dict(g, pkgs=keep)
        run_.append(g)
    return run_, waiting
