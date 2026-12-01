"""System sweep: look through what is already on the laptop, the way MVT
looks through a phone, against threat data refreshed every week.

1. Ubuntu packages with security fixes waiting, marked when the bug is on
   CISA's list of ones attackers are using right now.
2. Every pip, npm and cargo package already installed (your venvs, project
   node_modules, global installs) looked up in OSV: known malware and
   known vulnerabilities.
3. Live connections to known malware command servers (abuse.ch feeds),
   and /etc/hosts redirecting well-known sites.
4. Running programs started from /tmp or /dev/shm, deleted after starting,
   or pretending to be kernel threads; LD_PRELOAD and /etc/ld.so.preload.
5. Start-up places (autostart, services, cron, shell start-up files) that
   run from temp folders or contain download-and-run / reverse-shell code.
6. System files changed since their package installed them (dpkg --verify),
   and kernel modules that no package or DKMS put there.
7. Programs sitting in temp folders; YARA and ClamAV when installed.
"""
from __future__ import annotations

import datetime as dt
import glob
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from . import feeds, osv, progress, ui
from .bootaudit import STATE
from .scanner import LINE_RULES, HIGH, MEDIUM

HOME = Path.home()


def _run(cmd: list[str], timeout: int = 120) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


# never walked in a whole-system scan: virtual filesystems (they aren't files
# on a disk), snap images (read-only, signed by the store) and the signature
# databases themselves
DEEP_SKIP = [r"^/(proc|sys|dev|run(?!/media)|snap|var/lib/snapd/snaps|var/lib/clamav|lost\+found)(/|$)"]
DEEP_YARA = ["~", "/tmp", "/var/tmp", "/dev/shm", "/opt", "/usr/local", "/etc", "/srv", "/media", "/mnt",
             "/run/media"]


_DPKG_CHANGED: set[str] | None = None


def dpkg_changed() -> set[str]:
    """Package files whose checksum no longer matches (dpkg --verify), once per run."""
    global _DPKG_CHANGED
    if _DPKG_CHANGED is None:
        out = _run(["dpkg", "--verify"], 1800) if shutil.which("dpkg") else ""
        _DPKG_CHANGED = {m.group(1) for l in out.splitlines() if (m := re.match(r"^\S{9}\s+c?\s*(/\S.*)$", l))}
    return _DPKG_CHANGED


DEEP_STATE = "deep-scan.json"   # in STATE: when the last complete whole-disk scan ran
FULL_RESCAN_DAYS = 30


def deep_since() -> float | None:
    """Start time of the last whole-disk ClamAV pass, if a complete rescan isn't due."""
    try:
        d = json.loads((STATE / DEEP_STATE).read_text())
    except (OSError, ValueError):
        return None
    if time.time() - d.get("complete", 0) > FULL_RESCAN_DAYS * 86400:
        return None
    return d.get("last")


def deep_mark(started: float, complete: bool) -> None:
    try:
        d = json.loads((STATE / DEEP_STATE).read_text())
    except (OSError, ValueError):
        d = {}
    d["last"] = started
    if complete:
        d["complete"] = started
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / DEEP_STATE).write_text(json.dumps(d))


def deep_file_list(skip: list[str], progress, since: float | None = None) -> tuple[Path, int, int]:
    """Every file on every mounted drive, minus Ubuntu package files whose
    checksum dpkg confirms unchanged (they are byte for byte what the package
    shipped; dpkg --verify checks them). Returns (list file, files listed,
    files verified by checksum instead)."""
    owned: set[str] = set()
    if shutil.which("dpkg"):
        progress("checking installed system files against their package checksums (dpkg --verify)")
        changed = dpkg_changed()
        for lst in glob.glob("/var/lib/dpkg/info/*.list"):
            try:
                with open(lst, errors="replace") as f:
                    owned.update(l.rstrip("\n") for l in f)
            except OSError:
                pass
        owned -= changed
    skip_re = re.compile("|".join(skip))
    fd, name = tempfile.mkstemp(prefix="sentrix-files-", suffix=".txt")
    listed = verified = 0
    last = 0.0
    with os.fdopen(fd, "w") as out:
        stack = ["/"]
        while stack:
            d = stack.pop()
            try:
                it = os.scandir(d)
            except OSError:
                continue
            with it:
                for e in it:
                    path = e.path
                    try:
                        if e.is_dir(follow_symlinks=False):
                            if not skip_re.search(path):
                                stack.append(path)
                        elif e.is_file(follow_symlinks=False):
                            if path in owned:
                                verified += 1
                            elif since is not None and max((st := e.stat(follow_symlinks=False)).st_ctime,
                                                           st.st_mtime) < since:
                                continue  # unchanged since the last whole-disk scan
                            else:
                                out.write(path + "\n")
                                listed += 1
                    except OSError:
                        continue
            now = time.time()
            if now - last > 0.5:
                last = now
                progress(f"listing files: {listed:,} to scan, {verified:,} system files verified by checksum")
    owned.clear()
    return Path(name), listed, verified


def clamav_everything(cs: str, skip: list[str], progress, since: float | None = None) -> dict:
    """ClamAV over every file on every mounted drive that a package checksum
    doesn't already vouch for (only new or changed ones when `since` is given),
    read line by line so the progress shows each file."""
    listfile, listed, verified = deep_file_list(skip, progress, since)
    cmd = [cs, "--no-summary", f"--file-list={listfile}"]
    progress(f"ClamAV: loading signatures (about 15 s), then {listed:,} files")
    drives = [l.split()[0] for l in _run(["findmnt", "-rno", "TARGET,FSTYPE"], 10).splitlines()
              if len(l.split()) == 2 and l.split()[1] in ("ext4", "ext3", "ext2", "btrfs", "xfs", "vfat", "exfat",
                                                           "ntfs", "ntfs3", "fuseblk", "f2fs", "zfs")]
    out = {"n": 0, "denied": 0, "found": [], "drives": drives, "root": os.geteuid() == 0, "listed": listed,
           "verified": verified, "since": since, "finished": False}
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    except OSError:
        listfile.unlink(missing_ok=True)
        return out
    last = 0.0
    try:
        for line in p.stdout:
            line = line.rstrip("\n")
            if line.endswith(" FOUND"):
                out["n"] += 1
                out["found"].append(line)
            elif line.endswith((": OK", ": Empty file")):
                out["n"] += 1
            elif "Access denied" in line or "Permission denied" in line or "Can't open" in line:
                out["denied"] += 1
            else:
                continue
            now = time.time()
            if now - last > 0.25:
                last = now
                progress(f"ClamAV {out['n']:,} of {listed:,}: {line.rsplit(': ', 1)[0][-140:]}", out["n"])
        p.wait()
        # 0 clean, 1 found, 2 some files couldn't be read: all mean it got to the end;
        # a negative code means it was killed (cancelled)
        out["finished"] = p.returncode is not None and p.returncode >= 0
    finally:
        if p.poll() is None:
            p.kill()
        listfile.unlink(missing_ok=True)
    return out


def scan_memory(cs: str | None, rules: list[str], progress) -> dict:
    """Every running program's file and the libraries it has loaded, with
    ClamAV and YARA. As root this covers every process."""
    paths: set[str] = set()
    out = {"procs": 0, "hidden": 0, "deleted": [], "memfd": [], "hits": [], "files": 0, "root": os.geteuid() == 0}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            out["hidden"] += 1
            continue
        out["procs"] += 1
        try:
            name = Path(f"/proc/{pid}/comm").read_text().strip() or pid
        except OSError:
            name = pid
        if exe.startswith("/memfd:"):
            out["memfd"].append(f"{name} (pid {pid})")
            paths.add(f"/proc/{pid}/exe")
        elif exe.endswith(" (deleted)"):
            out["deleted"].append(f"{name} (pid {pid}): {exe[:-10]}")
            paths.add(f"/proc/{pid}/exe")
        else:
            paths.add(exe)
        try:
            with open(f"/proc/{pid}/maps") as f:
                for l in f:
                    parts = l.split(None, 5)
                    if len(parts) == 6 and "x" in parts[1] and parts[5].startswith("/"):
                        m = parts[5].strip()
                        if not m.endswith(" (deleted)") and not m.startswith("/dev/"):
                            paths.add(m)
        except OSError:
            pass
        progress(f"in memory: {name}")
    files = sorted(p for p in paths if p.startswith("/proc/") or os.path.isfile(p))
    out["files"] = len(files)
    fd, name = tempfile.mkstemp(prefix="sentrix-mem-", suffix=".txt")
    os.close(fd)
    listfile = Path(name)
    try:
        listfile.write_text("\n".join(files) + "\n")
        if cs:
            progress(f"ClamAV: {len(files)} programs and libraries in memory")
            res = _run([cs, "--infected", "--no-summary", f"--file-list={listfile}"], 3600)
            out["hits"] += [f"ClamAV: {l}" for l in res.splitlines() if l.endswith("FOUND")]
        for chunk in range(0, len(rules), 200):
            progress(f"YARA: {len(files)} programs and libraries in memory")
            res = _run(["yara", "-w", "-f", "-N", "--scan-list", *rules[chunk:chunk + 200], str(listfile)], 1800)
            out["hits"] += [f"YARA: {l.strip()}" for l in res.splitlines() if l.strip()]
    finally:
        listfile.unlink(missing_ok=True)
    return out


def yara_folders(rules: list[str], targets: list[str], timeout: int, progress) -> list[str]:
    hits: set[str] = set()
    for chunk in range(0, len(rules), 200):
        progress(f"YARA: {len(rules)} rule files on " + ", ".join(targets))
        out = _run(["yara", "-r", "-w", "-f", "-N", *rules[chunk:chunk + 200], *targets], timeout)
        hits |= {l.strip() for l in out.splitlines() if l.strip()}
    return sorted(hits)


def root_scan(home: str, rules_dir: str | None, skip_dir: str | None, use_clamav: bool, use_yara: bool,
              since: float | None = None) -> int:
    """`sentrix rootscan`, run as root through pkexec by a full scan: the parts
    that need to read everything. Writes nothing; results go to stdout as JSON
    lines for the scan that started it."""
    if os.geteuid() != 0:
        print(json.dumps({"ev": "error", "text": "rootscan must run as root"}), flush=True)
        return 1
    import signal
    import threading
    try:
        os.setpgrp()  # clamscan and yara run in this group, so they stop with it
    except OSError:
        pass
    parent = os.getppid()

    def watchdog():
        # the scan that started this was cancelled or closed: stop everything
        while True:
            time.sleep(2)
            if os.getppid() != parent:
                os.killpg(0, signal.SIGKILL)

    threading.Thread(target=watchdog, daemon=True).start()
    try:
        os.nice(10)
        subprocess.run(["ionice", "-c", "3", "-p", str(os.getpid())], capture_output=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        pass
    cs = shutil.which("clamscan") if use_clamav else None
    rules = sorted(str(p) for p in Path(rules_dir).glob("*.yar")) if rules_dir and use_yara and shutil.which("yara") else []

    def emit(ev, **kw):
        try:
            print(json.dumps({"ev": ev, **kw}), flush=True)
        except (BrokenPipeError, OSError):
            os.killpg(0, signal.SIGKILL)

    def prog(phase):
        return lambda text, count=None: emit("detail", phase=phase, text=text, count=count)

    emit("start")
    emit("result", phase="memory", data=scan_memory(cs, rules, prog("memory")))
    skip = DEEP_SKIP + (["^" + re.escape(skip_dir)] if skip_dir else [])
    emit("result", phase="clamav", data=clamav_everything(cs, skip, prog("clamav"), since) if cs else None)
    targets = [t.replace("~", home, 1) if t.startswith("~") else t for t in DEEP_YARA]
    emit("result", phase="yara", data={"hits": yara_folders(rules, [t for t in targets if os.path.isdir(t)], 7200,
                                                            prog("yara")) if rules else []})
    emit("end")
    return 0


class RootHelper:
    """The root half of a full scan with admin access: started once (one
    password prompt) and read in the background while the other steps run."""

    def __init__(self, rules_dir: Path | None, use_clamav: bool, use_yara: bool):
        import sys
        import threading
        self.results: dict[str, dict | None] = {}
        self.detail: dict[str, tuple[str, int | None]] = {}
        self.ok = False
        self.failed = ""
        self.thread = None
        self.started = time.time()
        bin_ = Path(__file__).resolve().parent.parent / "bin" / "sentrix"
        since = deep_since()
        cmd = ["pkexec", sys.executable, "-I", str(bin_), "rootscan", "--home", str(HOME),
               *(["--since", str(since)] if since else []),
               *(["--rules", str(rules_dir)] if rules_dir else []), "--skip", str(feeds.DIR),
               *(["--clamav"] if use_clamav else []), *(["--yara"] if use_yara else [])]
        try:
            self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        except OSError as e:
            self.proc, self.failed = None, f"admin access unavailable ({e})"
            return
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self):
        for line in self.proc.stdout:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("ev") == "start":
                self.ok = True
            elif e.get("ev") == "detail":
                self.detail[e["phase"]] = (e.get("text", ""), e.get("count"))
            elif e.get("ev") == "result":
                self.results[e["phase"]] = e.get("data")
        self.proc.wait()
        if not self.ok:
            self.failed = ("admin access was declined, so files and processes only root can read were skipped"
                           if self.proc.returncode in (126, 127) else
                           f"the admin part of the scan stopped (exit {self.proc.returncode})")

    def wait(self, phase: str, step) -> dict | None:
        """The root result for one phase, or None (then the step runs without root)."""
        if not self.proc:
            return None
        while phase not in self.results and self.proc.poll() is None:
            text, count = self.detail.get(phase, ("waiting for the admin part of the scan…", None))
            if step:
                if count is not None:
                    step.count = count
                step.update(detail=text)
            time.sleep(0.25)
        if self.thread:
            self.thread.join(1)
        return self.results.get(phase)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()


class Sweep:
    def __init__(self, deep: bool = False, admin: bool = False):
        self.admin = admin            # run the parts that need root through pkexec (asks for the password)
        self.deep = deep              # full scan: every file on every drive, and what's in memory
        self.root: RootHelper | None = None
        self.root_note = ""
        self.alerts: list[str] = []   # things to act on now
        self.warns: list[str] = []    # worth a look
        self.L: list[str] = []
        self.kev = feeds.kev()
        self.step = None

    def detail(self, text: str):
        if self.step:
            self.step.update(detail=text)

    def section(self, title: str):
        self.L.append("")
        self.L.append(ui.h2(title))

    def line(self, s: str):
        self.L.append("   " + s)

    # ------------------------------------------------------------ 1 apt
    def os_packages(self):
        self.section("System packages with security fixes waiting")
        if not shutil.which("apt"):
            self.line(ui.dim("skipped: this check needs apt (Debian, Ubuntu, Mint, Pop!_OS)"))
            return
        self.detail("asking apt which packages have updates")
        out = _run(["apt", "list", "--upgradable"], 60)
        sec = []
        for l in out.splitlines():
            m = re.match(r"(\S+?)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: (\S+)\]", l)
            if m and "security" in m.group(2):
                sec.append((m.group(1), m.group(4), m.group(3)))
        try:
            lists_age = (time.time() - max(p.stat().st_mtime for p in Path("/var/lib/apt/lists").glob("*Packages"))) / 86400
        except (ValueError, OSError):
            lists_age = None
        if not sec:
            self.line(ui.green("none") + (ui.dim(f" (package lists {lists_age:.0f} day(s) old)") if lists_age is not None else ""))
        else:
            rel = _run(["lsb_release", "-rs"]).strip()
            eco = f"Ubuntu:{rel}:LTS" if rel else "Ubuntu"
            exploited = {}
            try:
                for h in osv.query([(eco, n, cur) for n, cur, _ in sec], details=True, detail_limit=400):
                    cves = {c for i in h.ids for c in h.details.get(i, {}).get("aliases", [])}
                    cves |= {i.replace("UBUNTU-", "") for i in h.ids if i.startswith("UBUNTU-CVE-")}
                    hot = sorted(c for c in cves if c in self.kev)
                    if hot:
                        exploited[h.name] = hot
            except Exception:
                pass
            for n, cur, new in sec:
                tag = ui.red(f"  ACTIVELY EXPLOITED: {', '.join(exploited[n][:3])}") if n in exploited else ""
                self.line(f"{n} {cur} -> {new}{tag}")
            self.warns.append(f"{len(sec)} Ubuntu package(s) have security fixes waiting: run sudo apt upgrade")
            if exploited:
                self.alerts.append(f"{len(exploited)} installed package(s) have bugs attackers are exploiting now "
                                   f"({', '.join(list(exploited)[:4])}). Update today: sudo apt upgrade")
        snaps = [l.split()[0] for l in _run(["snap", "refresh", "--list"], 60).splitlines()[1:] if l.strip()]
        if snaps:
            self.line(f"snaps with updates: {', '.join(snaps[:10])}")
        if Path("/var/run/reboot-required").exists():
            self.line(ui.yellow("a restart is needed to finish security updates (kernel or core libraries)"))
            self.warns.append("Restart to finish installing security updates.")

    # ------------------------------------------------ 2 language packages
    def _pip_envs(self) -> list[Path]:
        sites = set(glob.glob(str(HOME / ".local/lib/python3*/site-packages")))
        for cfg in _run(["find", str(HOME), "-maxdepth", "5", "-name", "pyvenv.cfg", "-not", "-path", "*/node_modules/*",
                         "-not", "-path", "*/.cache/*", "-not", "-path", "*/snap/*"], 120).splitlines():
            sites |= set(glob.glob(str(Path(cfg).parent / "lib/python3*/site-packages")))
        return sorted(Path(s) for s in sites)

    def _npm_trees(self) -> list[Path]:
        locks = _run(["find", str(HOME), "-maxdepth", "6", "-path", "*/node_modules/.package-lock.json",
                      "-not", "-path", "*/node_modules/*/node_modules/*", "-not", "-path", "*/.cache/*",
                      "-not", "-path", "*/snap/*", "-not", "-path", "*/.vscode*/*"], 120).splitlines()
        g = _run(["npm", "root", "-g"], 30).strip()
        roots = [Path(l) for l in locks]
        if g and Path(g).is_dir():
            roots.append(Path(g))
        return roots

    def language_packages(self):
        self.section("Installed pip / npm / cargo packages (OSV: malware and known bugs)")
        pk: dict[tuple, set] = {}
        self.detail("finding your Python environments and node_modules folders")
        for site in self._pip_envs():
            for di in site.glob("*.dist-info"):
                try:
                    meta = (di / "METADATA").read_text(errors="replace")
                except OSError:
                    continue
                n = re.search(r"^Name:\s*(.+)$", meta, re.M)
                v = re.search(r"^Version:\s*(.+)$", meta, re.M)
                if n and v:
                    pk.setdefault(("pypi", n.group(1).strip(), v.group(1).strip()), set()).add(str(site).replace(str(HOME), "~"))
        for root in self._npm_trees():
            if root.name == ".package-lock.json":
                try:
                    data = json.loads(root.read_text())
                except (OSError, ValueError):
                    continue
                where = str(root.parent.parent).replace(str(HOME), "~")
                for key, info in (data.get("packages") or {}).items():
                    if isinstance(info, dict) and info.get("version") and key:
                        name = info.get("name") or key.rsplit("node_modules/", 1)[-1]
                        pk.setdefault(("npm", name, info["version"]), set()).add(where)
            else:
                for pj in list(root.glob("*/package.json")) + list(root.glob("@*/*/package.json")):
                    try:
                        d = json.loads(pj.read_text())
                        pk.setdefault(("npm", d["name"], d["version"]), set()).add("npm global")
                    except (OSError, ValueError, KeyError):
                        pass
        try:
            crates = json.loads((HOME / ".cargo/.crates2.json").read_text()).get("installs", {})
            for k in crates:
                parts = k.split()
                if len(parts) >= 2:
                    pk.setdefault(("cargo", parts[0], parts[1]), set()).add("cargo install")
        except (OSError, ValueError):
            pass
        eco_count = {}
        for e, _, _ in pk:
            eco_count[e] = eco_count.get(e, 0) + 1
        self.line(f"{len(pk)} package versions: " + ", ".join(f"{n} {e}" for e, n in sorted(eco_count.items())))
        if not pk:
            return
        self.detail(f"looking up {len(pk)} package versions on osv.dev")
        try:
            hits = osv.query(list(pk), details=True, detail_limit=400)
        except Exception as e:
            if isinstance(e, RuntimeError):
                self.line(ui.dim(f"skipped: {e}"))
                return
            self.line(ui.yellow(f"couldn't reach OSV ({e.__class__.__name__}); try again online"))
            self.warns.append("The installed-package check couldn't reach OSV.")
            return
        mal = [h for h in hits if h.malicious]
        for h in mal:
            where = ", ".join(sorted(pk[(next(k for k in osv.ECOSYSTEM if osv.ECOSYSTEM[k] == h.ecosystem), h.name, h.version)])[:3])
            self.line(ui.red(f"KNOWN MALWARE: {h.name}@{h.version} in {where} ({', '.join(h.malicious[:2])})"))
            self.alerts.append(f"Known malicious package installed: {h.name}@{h.version} ({where}). Remove it and change "
                               "passwords/tokens that were on this laptop.")
        vul = [h for h in hits if not h.malicious]
        sev_rank = {"critical": 0, "high": 1, "moderate": 2, "medium": 2, "low": 3}
        rows = []
        for h in vul:
            sevs = [h.details.get(i, {}).get("severity", "unknown") for i in h.ids]
            worst = min(sevs, key=lambda s: sev_rank.get(s, 4))
            cves = {c for i in h.ids for c in h.details.get(i, {}).get("aliases", [])}
            hot = sorted(c for c in cves if c in self.kev)
            fixed = next((h.details[i]["fixed"] for i in h.ids if h.details.get(i, {}).get("fixed")), "")
            key = (next(k for k in osv.ECOSYSTEM if osv.ECOSYSTEM[k] == h.ecosystem), h.name, h.version)
            rows.append((0 if hot else 1, sev_rank.get(worst, 4), h, worst, fixed, hot, sorted(pk.get(key, []))))
        rows.sort(key=lambda r: (r[0], r[1]))
        if rows:
            self.line(f"{len(rows)} with known vulnerabilities:")
        for _, _, h, worst, fixed, hot, where in rows[:20]:
            tag = ui.red(f" ACTIVELY EXPLOITED {', '.join(hot[:2])}") if hot else ""
            self.line(f"  {h.name}@{h.version} ({worst}, {len(h.ids)})" + (f" fixed in {fixed}" if fixed else "") +
                      ui.dim(f"  {', '.join(where[:2])}") + tag)
        if len(rows) > 20:
            self.line(ui.dim(f"  ... and {len(rows) - 20} more (full list in the saved report)"))
        # saved for `sentrix fix`
        found = []
        for _, _, h, worst, fixed, hot, where in rows:
            summary = next((h.details[i]["summary"] for i in h.ids if h.details.get(i, {}).get("summary")), "")
            found.append({"ecosystem": h.ecosystem, "name": h.name, "version": h.version, "where": where,
                          "severity": worst, "fixed": fixed, "ids": h.ids, "exploited": hot, "summary": summary})
        try:
            STATE.mkdir(parents=True, exist_ok=True)
            (STATE / "vulns.json").write_text(json.dumps({"time": time.time(), "packages": found}, indent=1))
        except OSError:
            pass
        crit = [r for r in rows if r[0] == 0 or r[1] == 0]
        for _, _, h, worst, fixed, hot, where in crit:
            why = "actively exploited" if hot else worst
            for w in where[:2]:
                place = re.sub(r"/lib/python[^/]+/site-packages$", "", w)
                self.warns.append(f"{h.name} {h.version} has a {why} bug{' (fixed in ' + fixed + ')' if fixed else ''}, "
                                  f"in {place}")
        if rows:
            self.warns.append(f"{len(rows)} installed package(s) have known security bugs ({len(crit)} critical). "
                              "See what each one is and fix them all with: sentrix fix")

    @staticmethod
    def _fix_hint(h, where: str, fixed: str) -> str:
        if where == "npm global":
            return f"npm install -g {h.name}@latest"
        if where == "cargo install":
            return f"cargo install {h.name}"
        if "site-packages" in where:
            env = re.sub(r"/lib/python[^/]+/site-packages$", "", where)
            pip = f"{env}/bin/pip" if env != where and not env.startswith("~/.local") else "pip"
            want = f'"{h.name}>={fixed.split(",")[0].strip()}"' if fixed else h.name
            return f"{pip} install -U {want}"
        return f"cd {where} && npm audit fix"

    # --------------------------------------------------------- 3 network
    def network(self):
        self.section("Connections to known malware servers")
        bad = feeds.bad_ips()
        peers = []
        for l in _run(["ss", "-tnpH", "state", "established"]).splitlines():
            parts = l.split()
            if len(parts) >= 4:
                ip = parts[3].rsplit(":", 1)[0].strip("[]")
                peers.append((ip, " ".join(parts[4:])))
        hits = [(ip, proc) for ip, proc in peers if ip in bad]
        weak_n = len(feeds.suspicious_ips())
        self.line(f"{len(peers)} open connection(s) compared with {len(bad)} known malware servers and "
                  f"{weak_n} IPs on several blocklists" if bad or weak_n else
                  ui.yellow("no feed yet: run sentrix update"))
        weak = feeds.suspicious_ips()
        for ip, proc in peers:
            if ip in weak and ip not in bad:
                self.line(ui.yellow(f"connected to {ip}, which is on several blocklists  {proc}"))
                self.warns.append(f"A program is connected to {ip}, an IP on several blocklists.")
        for ip, proc in hits:
            self.line(ui.red(f"CONNECTED TO {ip}: {bad[ip]}  {proc}"))
            self.alerts.append(f"A program is connected to {ip}, a known {bad[ip]}.")
        try:
            for line in open("/etc/hosts"):
                s = line.split("#")[0].split()
                if len(s) >= 2 and not s[0].startswith(("127.", "::1", "fe00", "ff0", "0.0.0.0")) and any(
                        re.search(r"(google|microsoft|windowsupdate|github|apple|ubuntu|canonical|bank|paypal|"
                                  r"npmjs|pypi|python|mozilla|chrome)", h) for h in s[1:]):
                    self.line(ui.red(f"/etc/hosts sends {' '.join(s[1:])} to {s[0]}"))
                    self.alerts.append(f"/etc/hosts redirects {s[1]} to {s[0]}.")
        except OSError:
            pass

    # ------------------------------------------------------- 4 processes
    def processes(self):
        self.section("Running programs")
        odd = 0
        if Path("/etc/ld.so.preload").exists() and Path("/etc/ld.so.preload").read_text().strip():
            self.line(ui.red("/etc/ld.so.preload is set: every program loads " + Path("/etc/ld.so.preload").read_text().strip()))
            self.alerts.append("/etc/ld.so.preload forces a library into every program (a rootkit trick).")
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                continue
            try:
                cmd = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace").strip()
                env = open(f"/proc/{pid}/environ", "rb").read()
            except OSError:
                cmd, env = "", b""
            name = cmd.split()[0] if cmd else exe
            if re.match(r"^/(tmp|var/tmp|dev/shm)/", exe):
                odd += 1
                self.line(ui.red(f"pid {pid} runs from a temp folder: {exe}"))
                self.alerts.append(f"A program is running from a temp folder: {exe}")
            elif exe.endswith(" (deleted)") and re.match(r"^/(tmp|var/tmp|dev/shm|home)/", exe):
                odd += 1
                self.line(ui.red(f"pid {pid} deleted its own program file after starting: {exe}"))
                self.alerts.append(f"A program deleted its own file after starting (malware hides like this): {exe}")
            if re.match(r"^\[[\w/:.-]+\]$", name):
                odd += 1
                self.line(ui.red(f"pid {pid} calls itself {name} like a kernel thread, but is {exe}"))
                self.alerts.append(f"A program pretends to be the kernel thread {name}: {exe}")
            if b"LD_PRELOAD=" in env:
                v = re.search(rb"LD_PRELOAD=([^\0]*)", env).group(1).decode(errors="replace")
                # snaps preload from their own read-only, signed image
                libs = [x for x in re.split(r"[: ]", v) if x and not x.startswith("/snap/")]
                if libs and not re.search(r"libgtk3-nocsd|libmozsandbox|libsandbox|vgpreload|libfakeroot", v):
                    v = ":".join(libs)
                    odd += 1
                    self.line(ui.yellow(f"pid {pid} ({name[:40]}) loads LD_PRELOAD={v}"))
                    self.warns.append(f"A program runs with LD_PRELOAD={v}.")
        if not odd:
            self.line(ui.green("nothing odd") + ui.dim(" (only your own programs are visible without root)"))

    # ------------------------------------------------------ 5 start-up
    def startup(self):
        self.section("Start-up places")
        files = []
        for pat in ["~/.config/autostart/*.desktop", "/etc/xdg/autostart/*.desktop", "~/.config/systemd/user/*.service",
                    "~/.config/systemd/user/*.timer", "/etc/systemd/system/*.service", "/etc/cron.d/*", "/etc/crontab",
                    "~/.bashrc", "~/.profile", "~/.bash_profile", "~/.zshrc", "~/.config/fish/config.fish",
                    "~/.config/fish/conf.d/*", "/etc/profile.d/*", "/etc/rc.local"]:
            files += [Path(p) for p in glob.glob(os.path.expanduser(pat))]
        cron = _run(["crontab", "-l"])
        found = 0
        sources = [(f, f.read_text(errors="replace")) for f in files if f.is_file() and f.stat().st_size < 500_000] + \
                  ([(Path("crontab -l"), cron)] if cron else [])
        for f, text in sources:
            for i, line in enumerate(text.splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                hit = None
                if re.search(r"(Exec(Start)?=|^\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+)[^\n]*(/tmp/|/dev/shm/|/var/tmp/)", line):
                    hit = (HIGH, "starts a program from a temp folder")
                else:
                    for sev, title, _, rx in LINE_RULES:
                        if sev in (HIGH, MEDIUM) and title != "Makes itself start automatically" and rx.search(line):
                            hit = (sev, title.lower())
                            break
                if hit:
                    found += 1
                    where = str(f).replace(str(HOME), "~")
                    self.line((ui.red if hit[0] == HIGH else ui.yellow)(f"{where}:{i}: {hit[1]}") + ui.dim(f"  > {line.strip()[:110]}"))
                    (self.alerts if hit[0] == HIGH else self.warns).append(f"{where}:{i} {hit[1]}")
        if not found:
            self.line(ui.green(f"nothing odd in {len(sources)} start-up file(s)"))

    # ----------------------------------------------- 6 integrity, modules
    def integrity(self):
        self.section("System files changed since install (dpkg --verify)")
        if not shutil.which("dpkg"):
            self.line(ui.dim("skipped: needs dpkg (Debian-based systems)"))
            return
        self.detail("comparing every system file with its package (dpkg --verify, takes a while)")
        out = _run(["dpkg", "--verify"], 1800)
        global _DPKG_CHANGED
        _DPKG_CHANGED = {m.group(1) for l in out.splitlines() if (m := re.match(r"^\S{9}\s+c?\s*(/\S.*)$", l))}
        changed = []
        for l in out.splitlines():
            m = re.match(r"^(\S{9})\s+(c?)\s*(/\S.*)$", l)
            if not m or m.group(2) == "c" or m.group(1)[2] != "5":
                continue
            path = m.group(3)
            if re.match(r"^/(usr/)?(s?bin|lib|lib64|libexec)/|^/usr/lib/|^/boot/", path) and not re.search(
                    r"\.pyc$|/__pycache__/|\.cache$|/locale/|/fonts/|/icons/|\.mo$", path):
                changed.append(path)
        if changed:
            for p in changed[:20]:
                self.line(ui.red(f"changed: {p}"))
            self.alerts.append(f"{len(changed)} system program/library file(s) differ from what their package installed "
                               f"(e.g. {changed[0]}). Rootkits replace system files like this.")
        else:
            self.line(ui.green("no system programs or libraries changed") + ui.dim(" (files only root can read are skipped)"))

        self.section("Kernel modules")
        owned = set()
        for lst in glob.glob("/var/lib/dpkg/info/*.list"):
            try:
                for p in open(lst, errors="replace"):
                    if "/modules/" in p:
                        owned.add(p.strip())
            except OSError:
                pass
        stray = []
        mods = [l.split()[0] for l in open("/proc/modules")] if os.path.exists("/proc/modules") else []
        for m in mods:
            self.detail(f"kernel module {m}")
            fn = _run(["modinfo", "-n", m], 10).strip()
            if not fn or fn.startswith("(builtin)"):
                continue
            real = os.path.realpath(fn)
            if fn in owned or real in owned or "/updates/dkms/" in fn or "/kernel/" in fn and fn.replace("/usr/lib/", "/lib/") in owned \
                    or fn.replace("/lib/", "/usr/lib/", 1) in owned:
                continue
            stray.append(f"{m} ({fn})")
        if stray:
            for s in stray[:10]:
                self.line(ui.yellow(f"not from any package or DKMS: {s}"))
            self.warns.append(f"{len(stray)} kernel module(s) loaded that no package installed.")
        else:
            self.line(ui.green(f"all {len(mods)} loaded modules come from packages or DKMS"))

    # --------------------------------------------- 7 files, YARA, ClamAV
    def files(self):
        self.section("Programs in temp folders, YARA and ClamAV")
        elves = []
        for d in ("/tmp", "/var/tmp", "/dev/shm"):
            for p in _run(["find", d, "-maxdepth", "3", "-type", "f", "-size", "+1k", "-size", "-200M"], 60).splitlines():
                try:
                    with open(p, "rb") as f:
                        if f.read(4) == b"\x7fELF":
                            elves.append(p)
                except OSError:
                    pass
        elves = [e for e in elves if not re.search(r"/(\.mount_|snap-private-tmp|systemd-private|claude-\d+|\.org\.chromium|"
                                                   r"go-build|pip-|cargo-install|\.X11-unix)", e)]
        for e in elves[:10]:
            self.line(ui.yellow(f"program in a temp folder: {e}"))
        if elves:
            self.warns.append(f"{len(elves)} program file(s) in temp folders.")
        targets = [str(HOME / "Downloads"), "/tmp", "/var/tmp", "/dev/shm", str(HOME / ".local/bin"),
                   str(HOME / ".config/autostart")]
        if self.deep:
            targets = [os.path.expanduser(t) for t in DEEP_YARA]
        from . import config
        targets += [os.path.expanduser(str(p)) for p in config.get("sweep_folders")]
        targets = list(dict.fromkeys(t for t in targets if os.path.isdir(t)))
        ydir = feeds.yara_dir()
        if not config.get("use_yara"):
            self.line(ui.dim("YARA: off (use_yara in sentrix.conf)"))
        elif shutil.which("yara") and ydir:
            rules = sorted(str(p) for p in ydir.glob("*.yar"))
            root = self.root.wait("yara", self.step) if self.root and self.deep else None
            hits = set(root["hits"]) if root else set(
                yara_folders(rules, targets, 7200 if self.deep else 900,
                             lambda t, c=None: self.detail(t.replace(str(HOME), "~"))))
            for h in sorted(hits)[:20]:
                self.line(ui.red(f"YARA: {h}"))
            if hits:
                self.alerts.append(f"YARA malware rules matched {len(hits)} file(s).")
            else:
                self.line(ui.green(f"YARA: {len(rules)} rule files, no matches") + ui.dim(f" in {', '.join(targets)}"))
        else:
            self.line(ui.dim("YARA: not installed (sudo apt install yara, then sentrix update)"))
        cs = (shutil.which("clamdscan") or shutil.which("clamscan")) if config.get("use_clamav") else None
        if not config.get("use_clamav"):
            self.line(ui.dim("ClamAV: off (use_clamav in sentrix.conf)"))
        elif cs and self.deep:
            self._clamav_everything(cs)
        elif cs:
            self.detail("ClamAV: loading signatures, then scanning " + ", ".join(t.replace(str(HOME), "~") for t in targets))
            out = _run([cs, "--infected", "--no-summary", *(["-r"] if cs.endswith("clamscan") else ["--fdpass", "-m"]), *targets], 3600)
            found = [l for l in out.splitlines() if l.endswith("FOUND")]
            for f in found[:20]:
                self.line(ui.red(f"ClamAV: {f}"))
            if found:
                self.alerts.append(f"ClamAV found {len(found)} infected file(s).")
            else:
                self.line(ui.green("ClamAV: nothing found") + ui.dim(f" in {', '.join(targets)}"))
        else:
            self.line(ui.dim("ClamAV: not installed (sudo apt install clamav)"))

    def _clamav_everything(self, cs: str) -> None:
        """ClamAV over every file on every mounted drive (as root when admin
        access was given, so nothing is skipped)."""
        started = time.time()
        res = self.root.wait("clamav", self.step) if self.root else None
        if res is None:
            if self.root_note:
                self.line(ui.yellow(self.root_note))
            res = clamav_everything(cs, DEEP_SKIP + ["^" + re.escape(str(feeds.DIR))], self._progress, deep_since())
        if res.get("finished"):
            deep_mark(self.root.started if self.root else started, complete=res.get("since") is None)
        if res.get("since"):
            when = dt.datetime.fromtimestamp(res["since"]).strftime("%a %d %b %H:%M")
            self.line(ui.dim(f"Only files new or changed since the last whole-disk scan ({when}) were read; every "
                             f"file is read again every {FULL_RESCAN_DAYS} days so new signatures reach old files too"))
        for f in res["found"][:30]:
            self.line(ui.red(f"ClamAV: {f}"))
        where = ", ".join(res["drives"]) or "/"
        who = " (with admin access)" if res.get("root") else ""
        if res["found"]:
            self.alerts.append(f"ClamAV found {len(res['found'])} infected file(s) on this laptop.")
        else:
            self.line(ui.green(f"ClamAV: {res['n']:,} files on every drive, nothing found{who}") + ui.dim(f"  (drives: {where})"))
        if res.get("verified"):
            self.line(ui.dim(f"{res['verified']:,} Ubuntu package files skipped by ClamAV: their checksums match what the "
                             "package shipped (dpkg --verify), so they are the original files"))
        if res["denied"]:
            self.line(ui.dim(f"ClamAV: {res['denied']:,} files only root can read were skipped "
                             "(give admin access in the Sentrix app's Full scan to check them too)"))

    def _progress(self, text: str, count: int | None = None) -> None:
        if self.step:
            if count is not None:
                self.step.count = count
            self.step.update(detail=text)

    def memory(self):
        """Every running program's file and every library it has loaded, scanned
        with ClamAV and YARA. Programs whose file was deleted after they started,
        or that run straight from memory (memfd), are pointed out."""
        self.section("Programs running in memory")
        from . import config
        res = self.root.wait("memory", self.step) if self.root else None
        if res is None:
            if self.root_note:
                self.line(ui.yellow(self.root_note))
            ydir = feeds.yara_dir()
            res = scan_memory(shutil.which("clamscan") if config.get("use_clamav") else None,
                              sorted(str(p) for p in ydir.glob("*.yar")) if ydir and shutil.which("yara")
                              and config.get("use_yara") else [], self._progress)
        hits = res["hits"]
        for h in hits[:20]:
            self.line(ui.red(h))
        if hits:
            self.alerts.append(f"Malware signatures matched {len(hits)} program(s) or librar(ies) running in memory.")
        for m in res["memfd"]:
            self.line(ui.yellow(f"runs straight from memory, with no file on disk: {m}"))
        if res["memfd"]:
            self.warns.append(f"{len(res['memfd'])} program(s) run from memory with no file on disk (a fileless-malware "
                              "trick, also used by a few sandboxes). Check you know them.")
        for d in res["deleted"][:10]:
            self.line(ui.dim(f"file deleted since it started (usually an update; restart it): {d}"))
        if not hits:
            who = ", every process (with admin access)" if res.get("root") else ""
            self.line(ui.green(f"{res['procs']} running programs, {res['files']} programs and libraries in memory: "
                               f"nothing found{who}")
                      + ui.dim(f"  ({res['hidden']} system processes only root can read were skipped)" if res["hidden"] else ""))

    # ------------------------------------------------------------- run
    def run(self, parts: list[str] | None = None) -> tuple[str, list[str], str]:
        t0 = time.time()
        age = feeds.age_days()
        steps = [("updates", self.os_packages), ("packages", self.language_packages), ("network", self.network),
                 ("processes", self.processes), *([("memory", self.memory)] if self.deep else []),
                 ("startup", self.startup), ("integrity", self.integrity), ("files", self.files)]
        labels = {"updates": "System updates", "packages": "Installed pip/npm/cargo packages",
                  "network": "Network connections", "processes": "Running programs", "startup": "Start-up places",
                  "integrity": "System files and kernel modules",
                  "memory": "Programs running in memory",
                  "files": "Every file on every drive (ClamAV, YARA)" if self.deep else "YARA and ClamAV file scan"}
        todo = [(n, fn) for n, fn in steps if not parts or n in parts]
        if self.deep and self.admin and any(n in ("memory", "files") for n, _ in todo):
            from . import config
            self.root = RootHelper(feeds.yara_dir(), config.get("use_clamav"), config.get("use_yara"))
            # wait for the password prompt's answer before the other steps start
            with progress.Step("Asking for admin access") as st:
                while self.root.proc and not self.root.ok and self.root.proc.poll() is None:
                    time.sleep(0.2)
                if self.root.thread and not self.root.ok:
                    self.root.thread.join(1)
                if self.root.ok:
                    st.done("Admin access given: root-only files and processes are checked too")
                else:
                    self.root_note = self.root.failed or "admin access wasn't available"
                    st.fail("Admin access declined: " + self.root_note)
                    self.root = None
        for i, (name, fn) in enumerate(todo, 1):
            a0, w0 = len(self.alerts), len(self.warns)
            with progress.Step(f"[{i}/{len(todo)}] {labels[name]}") as st:
                self.step = st
                try:
                    fn()
                except Exception as e:
                    self.line(ui.yellow(f"{name} check failed: {e}"))
                result = ("PROBLEM FOUND" if len(self.alerts) > a0 else
                          "worth a look" if len(self.warns) > w0 else "ok")
                st.done(f"[{i}/{len(todo)}] {labels[name]}: {result}")
            self.step = None
        head = [ui.h1(f"System sweep  {dt.datetime.now():%a %d %b %H:%M}"),
                ui.dim(f"Threat feeds updated {age:.0f} day(s) ago." if age is not None else
                       "Threat feeds never updated: run sentrix update") + ui.dim(f"  Took {time.time() - t0:.0f} s.")]
        verdict = [ "", ui.h2("Verdict")]
        verdict += [ui.red(f"   ! {a}") for a in self.alerts]
        verdict += [ui.yellow(f"   - {w}") for w in dict.fromkeys(self.warns)]
        if not self.alerts:
            verdict.append(ui.green("   No malware or intrusion found."))
        text = "\n".join(head + self.L + verdict)
        summary = (f"{len(self.alerts)} problem(s): {self.alerts[0]}" if self.alerts else
                   f"No malware found. {len(self.warns)} thing(s) to update or look at." if self.warns else
                   "No malware found, nothing to update.")
        return text, self.alerts, summary


def sweep(parts=None, save=True, deep=False, admin=False):
    """(text with ui colours, alerts, summary, saved report)"""
    from . import report
    with ui.colored():
        sw = Sweep(deep=deep, admin=admin)
        text, alerts, summary = sw.run(parts)
    path = None
    if save:
        verdict = "alert" if alerts else "review" if sw.warns else "clear"
        scope = ("full" if deep else "quick" if parts and "files" not in parts and "integrity" not in parts else
                 "standard" if not parts else "custom")
        path = report.save(report.build("sweep", text, verdict, summary, alerts, list(dict.fromkeys(sw.warns)),
                                        scope=scope, parts=parts or []))
    return text, alerts, summary, path


def latest() -> Path | None:
    from . import report
    return report.latest("sweep")
