# Changelog

## 2.1.0

- **The Sentrix app** (`sentrix app`, or Sentrix in the app grid): Overview with
  your protection status, Quick scan / Full scan / Scan a folder buttons,
  threat data with Update now, the last scan and what's switched on; Activity,
  every clone, install, login check and scan in plain words with a Safe /
  Unsafe / All clear verdict, grouped by day; reports that lead with the answer
  and fold away the details; Settings for every setting, Check for updates,
  Run login check now and Uninstall.
- Scans run from the app with a live radar animation, each step ticking off,
  what's being checked right now, and Cancel. They run at low CPU and disk
  priority.
- **Full scan** now means everything: ClamAV on every file on every mounted
  drive, YARA on your home and system folders and mounted drives, and every
  program running in memory with the libraries it loaded (programs whose file
  was deleted or that run from memory with no file are pointed out). With
  admin access (`sentrix sweep --deep --admin`, or the box in the app) it asks
  for your fingerprint or password through polkit, so root-only files and every
  process are checked too.
- **Self-healing fix** (`sentrix fix`, or Fix now in the app): each project is
  backed up, updated with `npm audit fix`, and checked with its own build and
  test scripts; bugs a parent package pins are forced to the fixed version with
  npm overrides (all at once, then one by one if that breaks something);
  "Also allow major versions" raises direct dependencies one at a time. Any
  change that breaks the project is undone, and `sentrix fix --undo` (or Undo
  this fix) puts back everything the last fix changed. Projects without a
  package-lock.json (bun, yarn, pnpm) get one, so npm can fix them; before,
  Fix quietly did nothing there. Python environments are checked with
  `pip check` and rolled back on conflicts. Tested on copies of real projects:
  16 of 22 bugs fixed with the builds still passing (0 before).
- Full scan reads every file that no Ubuntu package checksum vouches for
  (`dpkg --verify` covers the rest), USB and other drives under /run/media
  included; after the first one, only files new or changed since the last
  whole-disk scan are read, with a complete rescan every 30 days.
- Updates no longer rewrite the app-grid entry, icon cache or D-Bus files when
  nothing changed in them: rewriting them while Sentrix was open could crash
  GNOME Shell 50 and end the session.
- The login check no longer shows as a failed unit when it finds something.
- `sentrix scan --yes`, `SENTRIX_PROGRESS_JSON=1` (progress as JSON lines).

## 2.0.0

Guardpost is now **Sentrix**. This release also includes everything below
that was planned for 1.1.0 (it was never published on its own).

- New name everywhere: the `sentrix` command, `sentrix-*` timers and
  services, `~/.config/sentrix/sentrix.conf`, `~/.local/state/sentrix`,
  `~/.local/share/sentrix`, `SENTRIX_OFF=1`. The repository moved to
  github.com/Kumarsujay03/sentrix; the old address redirects.
- A Guardpost 1.x install moves over by itself on its next update: settings
  (your values kept), reports, the login-check baseline, threat feeds, the git
  clone hook and `init.templateDir`. The old timers, services, shell wrappers
  and program are removed. Terminals that were open during the update keep
  working through a small `guardpost` command that the next login removes.
  `GUARDPOST_OFF=1` still works.
- Install in one step: `curl -fsSL
  https://github.com/Kumarsujay03/sentrix/releases/latest/download/get-sentrix.sh | sh`.
  `get-sentrix.sh` ships with every release; it checks the archive's SHA-256
  before installing, and Sentrix keeps itself updated from then on.
- Every release now carries `guardpost-<version>.tar.gz` too, which is what
  Guardpost 1.x's updater looks for (`tools/make-archives.sh` builds both).
- The login check runs, saves its report, sends the notification and exits.
  It used to wait up to 10 minutes for a click on the notification and peaked
  near 300 MB right after login. It now reads the system log through the
  journal's index (only auth, kernel, logind, sleep and facelock entries) one
  line at a time: about 25 MB and 0.6 s of CPU, with the service's page cache
  held under 40 MB. The weekly sweep doesn't wait for a click either.
- Reports open in a window: click a notification (or its "Open report"
  button) and GNOME starts a small GTK 4 window by D-Bus activation, so
  nothing runs in the background waiting for the click. It shows each section
  with red and amber marks, browses older reports, and quits when closed.
  `sentrix report [number]` opens it from a terminal (`--text` prints).
- Reports are saved as JSON in `~/.local/state/sentrix/reports/`, including
  clone and install checks. A DANGER result after a clone also sends a
  notification. `sentrix reports` lists every kind (`--clone`, `--install`).
- The login report has its own sections for logins by method, face unlock by
  someone else or with a photo, USB storage and sudo commands.

## 1.1.0 (not released; included in 2.0.0)

- Fixed: "Install anyway? [y/N]" and other questions were never shown in a
  real terminal (Python can't open a terminal read-write, and the error was
  taken as "no"), so a DANGER result always stopped the install without
  asking. They now ask properly.
- Settings move to `~/.config/guardpost/guardpost.conf`: every setting is
  listed with its explanation, and the ones at their default are commented
  out with `#`. An old `config.json` is moved over. Updates add new settings
  to the file without touching yours. `guardpost config` shows what is in
  effect and points out mistakes; `guardpost config --edit` opens it.
- New settings: `boot_check`, `clone_check`, `install_check`,
  `package_check`, `ask_on`, `after_install_seconds`, `sweep_every` (applied
  to the timer at the next login), `sweep_folders`, `use_yara`, `use_clamav`,
  `notify_all_clear`, `online_lookups`.
- Live progress in the terminal: a spinner and bar with a count and the file
  or package being read, and a one-line result when each step ends. It covers
  scans, the dependency check, the sweep's numbered steps, the boot audit and
  feed downloads. Notifications and timers stay quiet.
- `guardpost reports`: every saved morning and sweep report, newest first, with
  its result on one line; `guardpost reports 3` opens one (`--boot`, `--sweep`,
  `--all`).
- Fewer false alarms in the morning check: snap updates (new revision mounts and
  the service files snapd rewrites), the DHCPv6 and mDNS ports on the local
  network link, the random UDP ports browsers open, and the "Temp" folder
  browsers use while updating extensions are no longer reported as changes.
- `guardpost scan` in your home folder or `/` now asks first and suggests
  `guardpost sweep`.
- `guardpost fix`: lists every installed package with a known security bug,
  what the bug is and the fixed version, grouped by project or environment,
  then updates them after you say yes (`npm audit fix` per project, `pip
  install -U` per venv). Each update goes through the install check, and a
  re-check afterwards shows what's fixed and what still needs a major update.
  `--list` only shows them; `--force` also does npm updates that need a new
  major version (with a warning). What's left is listed once per project. The sweep's verdict names the critical ones and
  points to `guardpost fix`.
## 1.0.0

First public release.

- `guardpost boot`: a report after every login of boots, time off, logins by
  method, failed attempts, wake-ups, USB storage, sudo, and changes to the
  places malware uses to stay on a machine.
- `guardpost scan` and a post-checkout hook: every `git clone` is checked for
  install hooks that download or run code, code hidden off the right edge of
  the screen, eval of encoded blobs, obfuscation, stealers, drop-box webhooks,
  reverse shells, miners, VS Code folder-open tasks, programs in the source,
  Trojan Source characters and look-alike package names.
- Layer 2: `npm/yarn/pnpm/bun install` and `pip install` are checked before
  and after. The dependency tree is resolved without running anything, looked
  up in OSV (malware and vulnerabilities), and the packages that run code on
  install are downloaded and read first.
- `guardpost sweep`, weekly: Ubuntu security updates (marked when on CISA KEV),
  installed pip/npm/cargo packages in OSV, connections to malware servers,
  odd processes, start-up entries, `dpkg --verify`, stray kernel modules,
  YARA and ClamAV.
- `guardpost update`, daily: threat feeds and new guardpost releases, checked
  by SHA-256 before they're installed.
