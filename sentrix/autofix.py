"""Self-healing fixes: update vulnerable packages, prove the project still
works, and undo whatever broke it.

For an npm project:
  1. back up package.json and the lockfiles
  2. check the project before touching it (build and test scripts), so a
     project that was already broken isn't blamed on the fix
  3. no package-lock.json (a bun/yarn/pnpm project, or none at all): make one
     from package.json without running anything, because npm's audit needs it
  4. `npm audit fix` (with --force only when asked), then check again
  5. bugs a parent package still pins: add npm "overrides" to the fixed
     versions (same major line first), check again; if that breaks the
     project, try them one at a time and keep only the ones that pass
  6. anything that broke the project is rolled back from the backup
For a Python environment: upgrade to the fixed versions, then `pip check`;
new conflicts are rolled back to the versions that were there before.

Nothing here runs a package's install scripts except npm itself during
`npm install`, the same as a normal install the user would run.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from . import progress
from .report import STATE

BACKUPS = STATE / "fix-backups"
LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "bun.lockb", "bun.lock", "yarn.lock", "pnpm-lock.yaml")
DEFAULT_TEST = "no test specified"


def _vt(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) or (0,)


def _run(cmd: list[str], cwd: Path, timeout: int = 900, env: dict | None = None) -> tuple[int, str]:
    e = dict(os.environ, CI="1", npm_config_fund="false", npm_config_audit="false", npm_config_update_notifier="false")
    if env:
        e.update(env)
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=e)
        return r.returncode, (r.stdout + r.stderr)
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout} s"
    except OSError as ex:
        return 127, str(ex)


def _tail(out: str, n: int = 2) -> str:
    lines = [l.strip() for l in out.strip().splitlines() if l.strip() and "WARN" not in l]
    return " | ".join(lines[-n:])[:240]


def choose_fixed(installed: str, fixed: str) -> str | None:
    """The fixed version to move to: the lowest one in the installed major line,
    else the lowest one above it."""
    cands = sorted({f.strip() for f in fixed.split(",") if f.strip()}, key=_vt)
    if not cands:
        return None
    major = _vt(installed)[0]
    same = [c for c in cands if _vt(c)[0] == major and _vt(c) > _vt(installed)]
    above = [c for c in cands if _vt(c) > _vt(installed)]
    return (same or above or [None])[0]


def clean_npm_version(name: str, installed: str, hint: str) -> str | None:
    """The lowest published version above `installed` with no known bug in OSV
    (same major line first). Advisory "fixed in" hints go stale when a newer
    advisory lands, so the registry and OSV are asked directly; the hint is
    the fallback when either can't be reached."""
    code, out = _run(["npm", "view", name, "versions", "--json"], Path.home(), 60)
    try:
        versions = json.loads(out) if code == 0 else []
    except ValueError:
        versions = []
    if isinstance(versions, str):
        versions = [versions]
    cur = _vt(installed)
    stable = [v for v in versions if re.fullmatch(r"\d+\.\d+\.\d+", v) and _vt(v) > cur]
    if not stable:
        return choose_fixed(installed, hint)
    same = sorted((v for v in stable if _vt(v)[0] == cur[0]), key=_vt)
    above = sorted((v for v in stable if _vt(v)[0] != cur[0]), key=_vt)
    cands = (same + above)[:80]
    try:
        from . import osv
        bad = {h.version for h in osv.query([("npm", name, v) for v in cands], details=False)}
    except Exception:
        return choose_fixed(installed, hint)
    return next((v for v in cands if v not in bad), None)


class NpmProject:
    def __init__(self, path: Path, log):
        self.path = path
        self.log = log
        self.pj = path / "package.json"
        self.backup = BACKUPS / time.strftime("%Y-%m-%d_%H%M%S") / path.name
        self.legacy = False  # the project already has a peer-version conflict npm tolerates only with this

    def npm(self, args: list[str], timeout: int = 1800) -> tuple[int, str]:
        """npm in the project. If npm refuses only because the project already
        has a peer-dependency conflict (ERESOLVE, the way it was installed), do
        the same step with --legacy-peer-deps, as the project's own install did."""
        code, out = _run(["npm", *args, *(["--legacy-peer-deps"] if self.legacy else [])], self.path, timeout)
        if code != 0 and not self.legacy and "ERESOLVE" in out:
            self.legacy = True
            place = str(self.path).replace(str(Path.home()), "~", 1)
            self.log(f"{place}: npm reports a version conflict that was already there (a plugin that doesn't list "
                     "this vite/react version); continuing the way the project was installed (--legacy-peer-deps)")
            code, out = _run(["npm", *args, "--legacy-peer-deps"], self.path, timeout)
        return code, out

    # ------------------------------------------------------------ safety
    def save(self) -> None:
        self.backup.mkdir(parents=True, exist_ok=True)
        for f in ("package.json", *LOCKS):
            if (self.path / f).exists():
                shutil.copy2(self.path / f, self.backup / f)
        (self.backup / "where.txt").write_text(str(self.path) + "\n")

    def restore(self, why: str) -> None:
        for f in ("package.json", *LOCKS):
            b = self.backup / f
            if b.exists():
                shutil.copy2(b, self.path / f)
            elif (self.path / f).exists() and f == "package-lock.json":
                (self.path / f).unlink()  # it didn't exist before the fix
        self.log(f"undid the changes ({why}); restoring the installed packages…")
        with progress.Step("Putting the project back as it was", quiet_done=True):
            if (self.path / "package-lock.json").exists():
                self.npm(["ci", "--ignore-scripts=false"], 1200)
            else:
                self.npm(["install", "--no-package-lock"], 1200)

    def scripts(self) -> dict:
        try:
            return json.loads(self.pj.read_text()).get("scripts", {}) or {}
        except (OSError, ValueError):
            return {}

    def checks(self) -> list[tuple[str, list[str]]]:
        """How to tell the project still works: its own build and test scripts."""
        s = self.scripts()
        out = []
        if "build" in s:
            out.append(("build", ["npm", "run", "build"]))
        test = s.get("test", "")
        if test and DEFAULT_TEST not in test:
            out.append(("tests", ["npm", "test"]))
        return out

    def works(self, label: str) -> tuple[bool, str]:
        for name, cmd in self.checks():
            with progress.Step(f"Checking the project still works: {name} ({label})", quiet_done=True):
                code, out = _run(cmd, self.path, 900)
            if code != 0:
                return False, f"{name} failed: {_tail(out)}"
        return True, ""

    # ------------------------------------------------------------ npm bits
    def has_npm_lock(self) -> bool:
        return (self.path / "package-lock.json").exists() or (self.path / "npm-shrinkwrap.json").exists()

    def make_lock(self) -> bool:
        other = next((f for f in LOCKS[2:] if (self.path / f).exists()), None)
        why = f"it uses {other}" if other else "it has no lockfile"
        self.log(f"no package-lock.json ({why}); making one from package.json so npm can fix it "
                 "(nothing is installed or run for this)")
        with progress.Step("Making package-lock.json from package.json", quiet_done=True):
            code, out = self.npm(["install", "--package-lock-only", "--ignore-scripts"], 900)
        if code != 0:
            self.log(f"couldn't make a package-lock.json: {_tail(out)}")
            return False
        return True

    def installed_versions(self, name: str) -> set[str]:
        code, out = _run(["npm", "ls", name, "--all", "--json"], self.path, 120)
        found: set[str] = set()

        def walk(node: dict):
            for n, info in (node.get("dependencies") or {}).items():
                if n == name and info.get("version"):
                    found.add(info["version"])
                walk(info)
        try:
            walk(json.loads(out[out.find("{"):] or "{}"))
        except ValueError:
            pass
        return found

    def overrides(self) -> dict:
        try:
            return dict(json.loads(self.pj.read_text()).get("overrides") or {})
        except (OSError, ValueError):
            return {}

    def direct(self) -> dict[str, str]:
        """name -> section, for packages the project lists itself (overrides can't change these)."""
        try:
            data = json.loads(self.pj.read_text())
        except (OSError, ValueError):
            return {}
        out = {}
        for sec in ("dependencies", "devDependencies", "optionalDependencies"):
            for n in (data.get(sec) or {}):
                out.setdefault(n, sec)
        return out

    def set_spec(self, name: str, section: str, spec: str) -> str | None:
        """Change one dependency's version range; returns the old one."""
        data = json.loads(self.pj.read_text())
        old = (data.get(section) or {}).get(name)
        if old is None:
            return None
        data[section][name] = spec
        m = re.search(r"\n( +)\"", self.pj.read_text())
        self.pj.write_text(json.dumps(data, indent=len(m.group(1)) if m else 2, ensure_ascii=False) + "\n")
        return old

    def set_overrides(self, ov: dict) -> None:
        data = json.loads(self.pj.read_text())
        if ov:
            data["overrides"] = ov
        else:
            data.pop("overrides", None)
        indent = 2
        try:
            m = re.search(r"\n( +)\"", self.pj.read_text())
            indent = len(m.group(1)) if m else 2
        except OSError:
            pass
        self.pj.write_text(json.dumps(data, indent=indent, ensure_ascii=False) + "\n")

    # ------------------------------------------------------------ the fix
    def fix(self, pkgs: list[dict], force: bool) -> list[str]:
        res: list[str] = []
        place = str(self.path).replace(str(Path.home()), "~", 1)
        if not self.pj.exists():
            return [f"{place}: skipped, no package.json any more"]
        if not shutil.which("npm"):
            return [f"{place}: skipped, npm isn't installed"]
        self.save()
        self.log(f"{place}: backed up package.json and lockfiles to {str(self.backup).replace(str(Path.home()), '~', 1)}")
        checks = self.checks()
        baseline_ok, why = self.works("before the fix") if checks else (True, "")
        if not checks:
            self.log(f"{place}: no build or test script, so only npm's own install check can tell if it still works")
        elif not baseline_ok:
            self.log(f"{place}: it doesn't build/test cleanly even before the fix ({why}); "
                     "fixing anyway, but a failing check after it can't be blamed on the fix")
        made_lock = False
        if not self.has_npm_lock():
            if not self.make_lock():
                return res + [f"{place}: couldn't fix, npm can't read its dependencies"]
            made_lock = True

        # 1. what npm can update by itself
        # always the safe update first: `npm audit fix --force` moves everything to new
        # major versions at once, so one breaking upgrade would undo every good fix
        # with it. Major versions are tried one package at a time below instead.
        cmd = ["npm", "audit", "fix"]
        with progress.Step(f"Updating {place} ({' '.join(cmd)})", quiet_done=True):
            code, out = self.npm(cmd[1:])
        if "ENOLOCK" in out:
            res.append(f"{place}: npm couldn't read a lockfile: {_tail(out)}")
        ok, why = self.works("after npm audit fix") if checks and baseline_ok else (True, "")
        if not ok:
            self.restore(f"after npm audit fix the {why}")
            res.append(f"{place}: npm's update broke the project ({why}), so it was undone")
            return res
        self.log(f"{place}: npm audit fix done (safe updates)")

        # 2. what a parent package still pins: overrides
        want: dict[str, str] = {}
        for p in pkgs:
            target = clean_npm_version(p["name"], p["version"], p.get("fixed") or "")
            if not target:
                self.log(f"{place}: no published version of {p['name']} is free of known bugs yet")
                continue
            still = [v for v in self.installed_versions(p["name"]) if _vt(v) < _vt(target)]
            if still and (p["name"] not in want or _vt(target) > _vt(want[p["name"]])):
                want[p["name"]] = target
        direct = self.direct()
        want_direct = {n: v for n, v in want.items() if n in direct}
        want = {n: v for n, v in want.items() if n not in direct}
        majors_done, majors_failed = [], []
        if want_direct and force:
            # packages the project lists itself: raise their version in package.json,
            # one at a time, keep each only if the project still works
            for n, v in sorted(want_direct.items()):
                old = self.set_spec(n, direct[n], f"^{v}")
                with progress.Step(f"Updating {n} to {v} (a new major version)", quiet_done=True):
                    code, out = self.npm(["install"])
                ok, why = (code == 0, f"npm install failed: {_tail(out)}")
                if ok and checks and baseline_ok:
                    ok, why = self.works(f"with {n} {v}")
                if ok:
                    majors_done.append(f"{n} {v}")
                    self.log(f"{place}: updated {n} to {v} and the project still works")
                else:
                    self.set_spec(n, direct[n], old)
                    self.npm(["install"])
                    majors_failed.append(n)
                    self.log(f"{place}: {n} {v} breaks the project ({why}); kept {old}")
        if not want:
            line = f"{place}: done"
            if majors_done:
                line += f"; moved {', '.join(majors_done)} to a new major version"
            if majors_failed:
                line += f"; {', '.join(majors_failed)} broke the project on a new major version, left as they were"
            if want_direct and not force:
                line += (f"; {', '.join(sorted(want_direct))} need a new major version of a package the project uses "
                         "directly: tick 'Also allow major versions' (sentrix fix --force) to try it safely")
            if made_lock:
                line += "; added package-lock.json (the project had none npm could use)"
            res.append(line)
            return res
        before = self.overrides()
        self.log(f"{place}: {len(want)} package(s) are still held back by a parent package: "
                 + ", ".join(f"{n} -> {v}" for n, v in sorted(want.items())) + "; trying npm overrides")

        def attempt(ov: dict, label: str) -> tuple[bool, str]:
            self.set_overrides({**before, **{n: f"^{v}" for n, v in ov.items()}})
            with progress.Step(f"Installing with overrides ({label})", quiet_done=True):
                code, out = self.npm(["install"])
            if code != 0:
                return False, f"npm install failed: {_tail(out)}"
            return self.works(f"with {label}") if checks and baseline_ok else (True, "")

        ok, why = attempt(want, "all overrides")
        kept = dict(want) if ok else {}
        if not ok:
            self.log(f"{place}: with all overrides the {why}; trying them one at a time")
            for n, v in sorted(want.items()):
                good, w = attempt({**kept, n: v}, f"{n} {v}")
                if good:
                    kept[n] = v
                    self.log(f"{place}: kept override {n} -> {v}")
                else:
                    self.log(f"{place}: override {n} -> {v} breaks the project ({w}); left as it was")
            # settle on what passed
            good, w = attempt(kept, "the overrides that passed") if kept else (True, "")
            if not good:
                kept = {}
        if not kept:
            self.set_overrides(before)
            with progress.Step("Going back to the versions npm chose", quiet_done=True):
                self.npm(["install"])
        dropped = sorted(set(want) - set(kept))
        line = f"{place}: done" + (f"; forced {', '.join(f'{n} {v}' for n, v in sorted(kept.items()))} with npm overrides"
                                   if kept else "")
        if dropped:
            line += f"; couldn't safely move {', '.join(dropped)} (it broke the project), left as they were"
        if majors_done:
            line += f"; moved {', '.join(majors_done)} to a new major version"
        if majors_failed:
            line += f"; {', '.join(majors_failed)} broke the project on a new major version, left as they were"
        if want_direct and not force:
            line += (f"; {', '.join(sorted(want_direct))} need a new major version of a package the project uses "
                     "directly: tick 'Also allow major versions' (sentrix fix --force) to try it safely")
        if made_lock:
            line += "; added package-lock.json (the project had none npm could use)"
        res.append(line)
        return res


def undo_last(log) -> list[str]:
    """Put back the package.json and lockfiles saved by the last fix, and reinstall."""
    runs = sorted(d for d in BACKUPS.glob("*") if d.is_dir()) if BACKUPS.is_dir() else []
    if not runs:
        return ["no fix to undo (no backups in " + str(BACKUPS).replace(str(Path.home()), "~", 1) + ")"]
    last = runs[-1]
    out = []
    for proj in sorted(p for p in last.iterdir() if p.is_dir()):
        try:
            where = Path((proj / "where.txt").read_text().strip())
        except OSError:
            continue
        place = str(where).replace(str(Path.home()), "~", 1)
        if not where.is_dir():
            out.append(f"{place}: skipped, the folder is gone")
            continue
        for f in ("package.json", *LOCKS):
            if (proj / f).exists():
                shutil.copy2(proj / f, where / f)
            elif f == "package-lock.json" and (where / f).exists():
                (where / f).unlink()  # the fix created it
        log(f"{place}: restored package.json and lockfiles from {last.name}; reinstalling")
        with progress.Step(f"Reinstalling {place}", quiet_done=True):
            cmd = ["npm", "ci"] if (where / "package-lock.json").exists() else ["npm", "install", "--no-package-lock"]
            code, o = _run(cmd, where, 1800)
            if code != 0 and "ERESOLVE" in o:
                code, o = _run(cmd + ["--legacy-peer-deps"], where, 1800)
        out.append(f"{place}: put back as it was before the fix" + ("" if code == 0 else f" (npm: {_tail(o)})"))
    shutil.move(str(last), str(last) + ".undone")
    return out


def fix_pip_env(pip: str, specs: list[str], place: str, log) -> str:
    """Upgrade, then `pip check`; roll back what it newly breaks."""
    def check() -> set[str]:
        code, out = _run([pip, "check"], Path.home(), 120)
        return set() if code == 0 else {l.strip() for l in out.splitlines() if l.strip()}

    names = [re.split(r"[<>=!~ ]", s, maxsplit=1)[0] for s in specs]
    code, out = _run([pip, "freeze"], Path.home(), 120)
    old = {l.split("==")[0].lower(): l.strip() for l in out.splitlines() if "==" in l}
    before = check()
    with progress.Step(f"Updating {place}", detail=" ".join(specs[:4]), quiet_done=True):
        code, out = _run([pip, "install", "-U", *specs], Path.home(), 1800)
    if code != 0:
        hint = " (needs admin rights)" if "Permission denied" in out or "EACCES" in out else ""
        return f"{place}: failed{hint}: {_tail(out)}"
    new = check() - before
    if new:
        back = [old[n.lower()] for n in names if n.lower() in old]
        log(f"{place}: the update broke other packages ({'; '.join(sorted(new))[:200]}); putting back {', '.join(back)}")
        _run([pip, "install", *back], Path.home(), 1800)
        return f"{place}: the update conflicted with other packages, so it was undone"
    return f"{place}: done"
