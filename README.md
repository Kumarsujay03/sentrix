<p align="center"><img src="docs/banner.svg" alt="Sentrix" width="100%"></p>

<p align="center">
<a href="https://github.com/Kumarsujay03/sentrix/actions/workflows/ci.yml"><img src="https://github.com/Kumarsujay03/sentrix/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="https://github.com/Kumarsujay03/sentrix/releases/latest"><img src="https://img.shields.io/github/v/release/Kumarsujay03/sentrix?color=82b497" alt="release"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-82b497" alt="MIT"></a>
</p>

**Sentrix** is a defence layer for a Linux laptop. It's aimed at developers, who
run code from strangers every day: repos you clone, packages you install, scripts in
fake "job interview" tasks. It needs no root and only the Python standard library, and
it keeps its threat data up to date by itself. Every check runs, saves its report and
exits; nothing stays running in the background.

```bash
curl -fsSL https://github.com/Kumarsujay03/sentrix/releases/latest/download/get-sentrix.sh | sh
```

One step, no root, updates itself. Details and other ways to install: [Install](#install).
Free and open source under the [MIT license](LICENSE).

*Sentrix was called Guardpost until 2.0. Installed copies move themselves over (see
[Coming from Guardpost](#coming-from-guardpost)).*

| Layer | When | What it does |
|---|---|---|
| **1. Clone check** | every `git clone` | reads the repo for malware tricks before you open, build or install it |
| **2. Install check** | every `npm/yarn/pnpm/bun install`, `pip install` | checks every package the install pulls in, **before** any of them runs, and again after |
| **3. Weekly sweep** | weekly, by itself | checks everything already on the laptop against fresh threat data, a bit like [MVT](https://github.com/mvt-project/mvt) does for phones |
| **Login audit** | each login | tells you when the laptop was switched on, who logged in and how, failed attempts, and what changed |
| **Sentrix app** | when you open it | your protection status, Quick and Full scans, every check in plain words, settings |
| **Auto-update** | daily, by itself | threat feeds, and new sentrix releases |

## 1. Every `git clone` is checked

<img src="docs/clone.svg" alt="sentrix catching a fake job-interview repo on git clone" width="100%">

A post-checkout hook reads every new clone; nothing in the repo runs. It looks for:

- install hooks that download or run code (npm `postinstall`, `setup.py`, `build.rs`, `curl | sh`)
- **code hidden off the right edge of the screen** behind hundreds of spaces, the way fake interview tasks hide stealers
- `eval`/`exec` of base64 or other encoded blobs, obfuscator output, packed JavaScript
- stealers: code that reads browser passwords, wallets, SSH keys or Discord/Telegram tokens *and* uses the network
- Discord/Telegram webhooks, paste sites and tunnels used to send stolen data out; servers given as bare IPs
- reverse shells, crypto miners, start-up persistence, turning off protections
- VS Code tasks set to `runOn: folderOpen` (they run when you open the folder), dev container `initializeCommand`
- programs inside the source, programs disguised as images, locked zips
- invisible characters: Trojan Source text-direction tricks, zero-width characters, look-alike letters
- look-alike package names (`reqeusts`, `axois`), checked against registry download counts and age
- custom package registries, lockfiles that download from odd servers

The result is **DANGER**, **REVIEW** or **LOOKS CLEAN**. The clone itself always finishes.

## 2. Installs are checked before anything runs, and after

<img src="docs/npm-install.svg" alt="sentrix checking an npm install" width="100%">

A clean repo can still pull in a malicious package. So when you run `npm install` or
`pip install`, sentrix first works out the **full dependency tree** in a temporary
folder without running anything (`npm --package-lock-only --ignore-scripts`,
`pip install --dry-run --only-binary=:all:`). Then it:

1. looks up every package and version in [OSV](https://osv.dev). That covers known
   **malware** (`MAL-*` entries and hijacked releases such as `ua-parser-js 0.7.29` or
   `ctx 0.2.2`) and known **vulnerabilities**;
2. downloads every package that runs code on install, plus the ones you named,
   checks its checksum and reads it with the clone-check rules. pip wheels are read
   too, including `.pth` files, which run on every Python start;
3. after the install, reads what actually landed in `node_modules` or
   `site-packages` and looks the installed versions up again.

Known malware or a HIGH finding asks **"Install anyway? [y/N]"**. Your own repos (no
remote, or your GitHub account in `trusted_owners`) skip the repo check but still get
the package check. `cargo install` and `make install` get the repo check. To skip once:
`SENTRIX_OFF=1 npm install`.

## 3. Weekly sweep of what's already installed

<img src="docs/sweep.svg" alt="sentrix weekly sweep" width="100%">

`sentrix sweep` runs weekly by itself (a missed run happens at the next login) and
sends a notification that opens the report in the [Sentrix app](#the-sentrix-app):

- **System updates**: packages with security fixes waiting, marked **ACTIVELY EXPLOITED** when the CVE is on CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) list
- **Installed packages**: every pip (venvs, `~/.local`), npm (project `node_modules`, global) and cargo package checked in OSV for malware and serious bugs
- **Network**: open connections to malware command servers ([abuse.ch](https://abuse.ch) Feodo Tracker, SSLBL) and to IPs on 4+ blocklists ([IPsum](https://github.com/stamparm/ipsum)); `/etc/hosts` redirecting well-known sites
- **Running programs**: started from `/tmp` or `/dev/shm`, deleted their own file, posing as kernel threads; `LD_PRELOAD` and `/etc/ld.so.preload`
- **Start-up places**: autostart entries, services, cron jobs and shell start-up files that run from temp folders or contain download-and-run code
- **System files** changed since their package installed them (`dpkg --verify`), and kernel modules that no package installed
- **YARA and ClamAV** on Downloads, temp folders and start-up folders, when installed (see below)

**Full scan.** `sentrix sweep --deep` (or **Full scan** in the app) checks everything:
ClamAV on every file on every mounted drive, USB drives included; YARA on your home
and system folders; and every program running in memory with the libraries it
loaded, pointing out programs whose file was deleted or that run with no file at all.
Files that an Ubuntu package checksum vouches for are left to `dpkg --verify`, and
after the first full scan only files new or changed since then are read again (with
a complete rescan every 30 days). It runs at low CPU and disk priority, so you can
keep working. Add `--admin` (or tick the box in the app) and it asks for your
fingerprint or password through polkit, so files and processes only root can read
are checked too.

**Fixing what the sweep finds.** `sentrix fix` (or **Fix now** in the app) lists every
installed package with a known security bug, what the bug is and which version fixes
it, grouped by project. After you say yes, it heals each project on its own:

1. backs the project up (`~/.local/state/sentrix/fix-backups`);
2. updates it with `npm audit fix`, or `pip install -U` in that venv, through the
   install check;
3. when a parent package pins the buggy version, forces the fixed one with npm
   overrides (all at once, then one by one if that breaks something);
4. runs the project's own build and test scripts, and undoes any change that
   breaks them. Python environments are checked with `pip check` and rolled back on
   conflicts.

Projects without a `package-lock.json` (bun, yarn, pnpm) get one, so npm can fix
them. Updates to a new major version are left out unless you ask for them with
`sentrix fix --force` ("Also allow major versions" in the app), which raises direct
dependencies one at a time, with the same build and test check. `sentrix fix --undo`
(**Undo this fix** in the app) puts back everything the last fix changed, and
`sentrix fix --list` only shows what would be fixed.

## Login audit

At login Sentrix reads the system log and the places malware uses to stay on a
machine, saves a report and exits, all within a few seconds (it uses about 25 MB).
About 20 seconds after you log in, a notification says **all clear** or **check your
laptop**. The report lists every power-on and power-off with the time the laptop was
off, recovery boots, power-ons during your quiet hours, boots where nobody logged in,
every login and unlock with its method (password, fingerprint, face, SSH, automatic),
logins by anyone else, failed attempts, wake-ups, USB drives and `sudo` commands. It
also lists what changed since last time: services, timers, cron, autostart, shell
start-up files, PAM, SSH keys, setuid programs, open ports, accounts, admin groups,
extensions and packages.

Linux only sees its own boots. A firmware (BIOS/UEFI) password and disk encryption
cover someone booting another system.

## The Sentrix app

<img src="docs/app-overview.png" alt="the Sentrix app: Overview" width="100%">

`sentrix app`, or **Sentrix** in the app grid, opens the app. It has four pages:

- **Overview**: whether your laptop looks safe and why, with **Quick scan**, **Full
  scan** and **Scan a folder** buttons; security bugs in installed packages with
  **Fix now**; how old the threat data is (**Update now**); the last scan; which
  checks are switched on and when the next weekly scan runs; and recent activity.
- **Scan**: pick a quick scan (about a minute), a full scan (everything, see
  [Full scan](#3-weekly-sweep-of-whats-already-installed)) or a folder. While it runs, a
  radar turns, each step ticks off with its result, and a live list shows what's
  being checked right now. **Cancel** stops it.
- **Activity**: every clone, install, login check, scan and fix in plain words,
  grouped by day, each marked **Safe**, **Unsafe**, **All clear** and so on. Filter
  by kind; click one to open its report.
- **Settings**: every setting from `sentrix.conf`, each with a switch, a list or a
  box; **Check for updates**, **Run login check now** and **Uninstall**.

<img src="docs/app-scan.png" alt="a full scan running in the Sentrix app" width="100%">

<img src="docs/app-activity.png" alt="the Activity page of the Sentrix app" width="100%">

Each check saves its report in `~/.local/state/sentrix/reports/`. A report leads with
the answer (what was checked, the verdict and what needs your attention) and folds
the details away underneath, one part of the check per row: for the login check,
power on and off, logins by method, failed attempts, face unlock by someone else or
with a photo, wake-ups, USB storage, sudo commands and changes since the last check;
for clone and install checks, each finding with the file and line. Red means check
this, amber means worth a look. **Copy as text** copies the whole report.

<img src="docs/app-report.png" alt="a clone report in the Sentrix app: a fake job-interview repo marked Unsafe" width="100%">

Click a notification, or its **Open report** button, and the app opens on that
report. Nothing waits in the background for the click: GNOME starts the app when you
click (D-Bus activation), and it quits when you close it. A scan you started stops
with it.

```bash
sentrix app              # open the app
sentrix report           # the newest report in the app
sentrix reports          # every saved report, newest first, with its result
sentrix report 3         # number 3 from that list (--text prints it instead)
```

The app needs GTK 4 for Python (`python3-gi` and `gir1.2-gtk-4.0`, installed with
GNOME). Without it, reports open as text and everything else works from the
terminal.

## YARA and ClamAV: do you need them?

Both are optional. sentrix works without them; with them, the weekly sweep, full
scans and `sentrix scan` also match known malware *files*.

- **[ClamAV](https://www.clamav.net)** is an open-source antivirus engine. It
  compares files with about 3.6 million signatures of known viruses, trojans and
  other malware. Its own service (`clamav-freshclam`) downloads new signatures
  several times a day.
- **[YARA](https://virustotal.github.io/yara/)** is a pattern-matching tool that
  security researchers use to describe malware families. sentrix downloads
  [Elastic's open Linux malware rules](https://github.com/elastic/protections-artifacts)
  and refreshes them daily.

**Recommended: install both.** They cost nothing when idle and add a second
opinion, especially on what lands in Downloads.

```bash
sudo apt install clamav yara                  # Debian / Ubuntu
sudo dnf install clamav clamav-update yara    # Fedora
```

Loading ClamAV's database takes about 15 seconds, so the quick clone and install
checks use ClamAV only through its background service (`clamav-daemon`, about 1 GB
of RAM). Without that service, ClamAV runs in the weekly sweep and in `sentrix scan`.

## Install

**One step** (Linux, no root, about a minute):

```bash
curl -fsSL https://github.com/Kumarsujay03/sentrix/releases/latest/download/get-sentrix.sh | sh
```

It downloads the latest release, checks its SHA-256, installs Sentrix in your home
folder, switches on the clone and install checks, the login check and the weekly
sweep, and from then on **updates itself** every day. Open a new terminal afterwards.

Prefer to read a script before running it? It's short:

```bash
curl -fsSLO https://github.com/Kumarsujay03/sentrix/releases/latest/download/get-sentrix.sh
less get-sentrix.sh
sh get-sentrix.sh
```

**Needs:** Python 3.10+, git, curl or wget. Every check runs on any distribution;
the system-update and `dpkg --verify` checks need a Debian-based one, and the
timers need a systemd user session (standard on desktop Linux). For the app:
GTK 4 for Python (`sudo apt install python3-gi gir1.2-gtk-4.0`, already there
on GNOME). Optional extra malware signatures: [YARA and ClamAV](#yara-and-clamav-do-you-need-them).

**Other ways:**

- From the [latest release](https://github.com/Kumarsujay03/sentrix/releases/latest):
  download `sentrix-<version>.tar.gz` and its `.sha256`, check it
  (`sha256sum -c sentrix-<version>.tar.gz.sha256`), unpack it and run `./install.sh`.
- From source: `git clone https://github.com/Kumarsujay03/sentrix && cd sentrix && ./install.sh`
  (installs that checkout; it still updates itself from releases).

Everything goes in your home folder:

| | |
|---|---|
| program (one folder per version) | `~/.local/share/sentrix/app/` |
| command | `~/.local/bin/sentrix` |
| settings | `~/.config/sentrix/sentrix.conf` |
| reports | `~/.local/state/sentrix/reports/` |
| threat feeds | `~/.local/share/sentrix/feeds/` |

Remove it with `sentrix uninstall`. Reports and settings are kept.

## Updates

A daily timer runs `sentrix update`, which:

1. refreshes the threat feeds (CISA KEV, abuse.ch, IPsum, YARA rules). OSV is
   queried live on every check, so package checks always use the newest data;
2. checks the [latest release](https://github.com/Kumarsujay03/sentrix/releases/latest).
   If it's newer, sentrix downloads it, checks its SHA-256, installs it next to the
   current version and switches over, then sends a notification. If anything fails,
   the old version keeps running.

To get a notification instead of automatic installs, set `auto_update = false` in
the settings. `sentrix update --check` only checks.

## Commands

```text
sentrix app                                        open the Sentrix app
sentrix scan [folder | URL | owner/repo] [--all]   check code for malware
sentrix sweep [--last] [--only packages,network]   check what's installed
sentrix sweep --deep [--admin]                     full scan: every file, every program in memory
sentrix boot [--last] [--days N]                   what happened to the laptop
sentrix report [number] [--text]                   open a report in the app
sentrix reports [number] [--boot | --sweep | --clone | --install]   saved reports
sentrix fix [--list] [--force] [--undo]            fix packages with known security bugs
sentrix update [--check]                           feeds and new releases
sentrix uninstall
```

## Settings

All settings are in `~/.config/sentrix/sentrix.conf`, each with an explanation
above it, and on the app's **Settings** page. Lines starting with `#` are at their default; remove the `#` and edit the
value to change one. Changes apply the next time sentrix runs.

```bash
sentrix config          # what's in effect, and any mistakes in the file
sentrix config --edit   # open the file in your editor
```

```ini
# Linux accounts allowed to log in to this laptop. Empty [] means just you.
# owners = []

# GitHub accounts whose repos skip the repo check (your own code).
trusted_owners = ["your-github-name"]

# "daily", "weekly", "every 15 days", "monthly", or any systemd OnCalendar value.
# sweep_every = "weekly"
```

| Setting | Default | What it does |
|---|---|---|
| `boot_check` | `true` | report after each login |
| `owners` | `[]` (you) | accounts allowed to log in; others are flagged |
| `quiet_hours` | `[3, 8]` | hours when a power-on or wake-up is flagged |
| `clone_check` | `true` | check every new `git clone` |
| `install_check` | `true` | check npm/pip/yarn/pnpm/bun/uv/cargo/make installs |
| `package_check` | `true` | also check every package an install downloads |
| `ask_on` | `"danger"` | when to ask "Install anyway?": `"danger"` or `"review"` |
| `trusted_owners` | `[]` | GitHub accounts whose repos skip the repo check |
| `after_install_seconds` | `60` | time limit for the after-install check |
| `sweep_every` | `"weekly"` | how often the sweep runs |
| `sweep_folders` | `[]` | extra folders for YARA and ClamAV |
| `use_yara`, `use_clamav` | `true` | use them when installed |
| `notify_all_clear` | `true` | notify even when nothing was found |
| `auto_update` | `true` | install new releases by itself |
| `online_lookups` | `true` | OSV and registry lookups (only names and versions are sent) |

## Coming from Guardpost

Sentrix 2.0 is Guardpost with a new name. A Guardpost 1.x install updates itself
within a day (or run `guardpost update`); releases carry a `guardpost-<version>.tar.gz`
copy so the old updater finds them. The update moves everything over:

- settings: `~/.config/guardpost/guardpost.conf` becomes `~/.config/sentrix/sentrix.conf`, your values kept
- reports, the login-check baseline and threat feeds move to the `sentrix` folders; old reports still show in `sentrix reports`
- the git clone hook folder moves and `init.templateDir` follows it
- the `guardpost-*` timers and services, the shell wrappers and the old program are removed; `sentrix-*` ones take over
- terminals that were open during the update still call `guardpost`, so a small `guardpost` command passes them on to `sentrix` until your next login removes it
- `GUARDPOST_OFF=1` still works as well as `SENTRIX_OFF=1`

## Privacy

sentrix never uploads your files. It sends only package names and versions (to
osv.dev and the npm/PyPI download-count services) and downloads public feeds and
releases. Reports stay on your laptop.

## Limits

No scanner can prove that code is safe. sentrix reads code; it doesn't run it.
Code built to look harmless, or malware that's too new to be listed, can get through.
A "REVIEW" or "DANGER" result means *read before you run*.

## Contributing

Ideas, new detection rules and fixes are welcome. Fork the repo, make your change on
a branch, and open a pull request. Before you open it, run the tests:

```bash
python3 -I tests/test_scanner.py   # unit tests
bash tests/check-migration.sh      # Guardpost 1.0.0 -> this version, in a throwaway HOME
bash tests/check-get.sh            # the one-step installer, in a throwaway HOME
```

- New detection patterns go in `sentrix/rules.json`, with a test in
  `tests/test_scanner.py` that shows the pattern catching a sample and not flagging
  normal code.
- Build malicious-looking samples from pieces at test time (see `J([...])` in the
  tests), so the repo itself never looks like malware.
- CI runs the tests, shellcheck, a full install and the Guardpost migration on every pull request.
- Release downloads come from `tools/make-archives.sh`. Keep the `guardpost-<version>`
  archive in it: Guardpost 1.x installs only update through that name.

New versions are published by the maintainer. Installed copies pick them up within a
day.

To report a security problem in sentrix itself, open a
[private security advisory](https://github.com/Kumarsujay03/sentrix/security/advisories/new).

MIT licensed.
