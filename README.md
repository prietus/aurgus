# aurgus

An AUR helper for Arch Linux that **audits PKGBUILDs before building them**,
remembers what you already reviewed, and treats the AUR's servers with care.

Named after Argus, the giant with a hundred eyes.

```
aurgus                     # = aurgus -Syu
aurgus -S aur/foo          # install from the AUR
aurgus foo                 # search repos + AUR, pick what to install
aurgus audit foo           # audit a package without building it
```

## Why another helper

yay and paru are excellent. aurgus exists because of one gap: when you
update an AUR package, every helper shows you a PKGBUILD diff and leaves the
rest to you. After several real cases of malware in the AUR, aurgus adds a
second pair of eyes to that step:

- **Static audit** of the PKGBUILD, `.install` scripts, shipped pacman hooks
  and the added lines of patches: download-and-execute (`curl | sh`, a file
  fetched on one line and run on another), decode-and-execute, reverse
  shells (`/dev/tcp`, netcat), `npm`/`bun`/`pip install` from an install
  script, `sudo` in the build, compiled executables committed to the
  package repository, backdoor accounts, sudoers and SSH server changes,
  access to browser profiles, keyrings and SSH keys, `LD_PRELOAD`, setuid
  bits, persistence (`systemctl enable`, cron, autostart), bare-IP URLs,
  URL shorteners and paste sites, very long encoded blobs, and more. Common
  disguises are undone before matching: split quotes (`'b''u''n'`), `${IFS}`
  as a separator, `$'\x62…'` escapes and commands assembled from variables.
  Each finding points to the exact file and line.
- **Review with memory.** aurgus records which commit of each package base
  you approved. On the next update it shows only the diff since then, only
  the findings that are *new*, any **new download host**, and whether the
  **maintainer changed** (and how many other packages the new one has).
- **Changes of hands.** The takeovers of 2026 began with an abandoned
  package being adopted and then modified. aurgus reads the package's git
  history and says so when the latest changes come from someone with no
  earlier commits in it, after years without any. Each of those alone is
  routine in the AUR and only a low-severity note; together they are a
  warning. (Among 120 long-lived packages changed in the last 45 days, 4
  show both.) Author lines in git can be forged; the maintainer recorded
  by the AUR cannot, and is checked separately.
- **Typosquats.** `yyay`, `paur`, `dropbpx`: when a package you ask for is
  less than three months old, has almost no votes and its name is one
  typing slip away from a well-known one (a swapped, missing or doubled
  letter, a neighbouring key), aurgus says which name it resembles and
  asks, with "no" as the default, before anything is downloaded. On the
  whole AUR that question would come up for about 1 package in 750.
- **Honest signals, not scores.** Being new, having few votes or being
  orphaned is the normal state of most of the AUR and says nothing about a
  package's intent. aurgus shows those facts as neutral, dim tags
  (`[new: 12 days, no votes]`) so you know how many other eyes have been on
  a package. They never block anything and are never colored as warnings.
- **Findings are things to read, not verdicts.** A high-severity finding
  asks you for an explicit "yes" after showing you the line. Only unattended
  runs (`--noconfirm`) refuse to build such a package, because nobody is
  there to read it.

The rules are measured, not guessed. `tests/corpus` holds defanged
reconstructions of the AUR incidents reported between July 2025 and October
2026, generic attack techniques and ordinary packages; a test records what
the audit says about each one. Of 19 incident recipes, 17 raise a
high-severity finding. The two that do not carry nothing unusual in the
recipe itself: the payload was in an upstream repository the package had
been pointed at, which aurgus only reports as a new download host when you
update a package you had already reviewed.

On 400 real packages (the 100 most popular plus 300 picked at random,
December 2026) the audit reports no high-severity finding. About 6% get a
medium one, mostly a setuid `chrome-sandbox` or a service
enabled at install time: true, and worth knowing.

## Builds are isolated

The audit reads the recipe; it cannot read what the recipe downloads. So
when [bubblewrap](https://github.com/containers/bubblewrap) is installed,
aurgus also runs `makepkg` in a sandbox:

- The build sees an **empty home directory** that exists only for that
  build. Your SSH keys, keyrings, browser profiles, tokens and shell history
  are not there to be read, and the environment is reduced to what a build
  needs (no agent or session-bus sockets).
- The system is **read-only**; the build can write to its own directory,
  to the directories your `makepkg.conf` names and to ccache if you use it.
- **The network is off while compiling.** Sources are downloaded, verified
  and `prepare()` runs with network access; `build()`, `check()` and
  `package()` run without it. Many builds do download dependencies while
  compiling (Go modules, npm): when that step fails, aurgus asks whether to
  repeat it with the network, still without your files, and remembers the
  answer for that package. That question comes at once: tools that would
  retry for minutes before giving up (cargo, npm, pip) are told not to, and
  a step that keeps retrying anyway is stopped.
- `sudo` does not work inside it, and the package's `.git` directory is
  read-only, so a build cannot plant something for aurgus to run later.

A sandboxed build shows makepkg's progress and one status line with what
the compiler is doing; the complete output goes to
`~/.cache/aurgus/log/<package>.log` (`--buildoutput` shows it all). When a
step fails for a reason aurgus recognises, it says so in a line instead of
leaving a page of stack traces: a build that wanted the network gets the
question above, and one that failed on top of files left by an earlier
build is repeated from clean sources, which aurgus then does from the
start for that package. Only a build that really fails shows its last
lines and where the log is.

Signed sources still verify: the sandbox gets a copy of your *public*
keyring. `--nosandbox` (or `sandbox = false`) turns it all off; without
bubblewrap aurgus warns and builds the old way.

What it does not cover: the content of the package and its install script
are installed and run as root by pacman afterwards. That is what the audit
of `.install` files and hooks is for.

## Respecting the AUR

The AUR allows about 4000 RPC requests per IP per day. aurgus is designed
so that normal use costs a handful:

- `info` lookups are **batched**, as many names per request as fit in the URL.
- Every RPC answer (including "not found") is **cached on disk** with a TTL.
- Requests are spaced by 250 ms and counted against a **daily soft cap of
  3000**; aurgus refuses to go beyond it.
- HTTP 429/5xx get **exponential backoff** honoring `Retry-After`.
- Searching uses the official **metadata dump** (`packages-meta-v1.json.gz`),
  fetched with `If-None-Match`/`If-Modified-Since` at most once per hour, and
  converted to a compact local index. `-Ss` then runs entirely offline, faster
  than `pacman -Ss`.
- `-git` packages are checked against **upstream** with `git ls-remote`,
  never through the AUR.
- The User-Agent identifies the client.

`aurgus -Ps` shows how many requests were made today.

## Usage

aurgus accepts pacman's syntax and forwards anything it doesn't handle to
pacman (with `sudo` when needed, never run aurgus as root).

| Command | What it does |
|---|---|
| `aurgus` / `aurgus -Syu` | Upgrade repos and AUR packages |
| `aurgus -Syu --devel` | Also rebuild `-git` packages with new upstream commits |
| `aurgus -S foo aur/bar` | Install; `aur/` and `repo/` prefixes force the source |
| `aurgus foo bar` | Numbered search in repos + AUR, then install the selection |
| `aurgus -Ss foo` | Search (local index; falls back to the RPC when stale) |
| `aurgus -Si foo` | Package info, with review hints |
| `aurgus -Qu` / `-Qua` | List upgrades / only AUR upgrades (`--devel` for `-git`) |
| `aurgus -Sc` | Clean pacman's cache, aurgus build directories and archive downloads; keeps the AUR packages a rollback may need (`-Scc` removes them too) |
| `aurgus -G foo` | Clone the AUR repository into the current directory |
| `aurgus -Ps` | Statistics about installed AUR packages |
| `aurgus audit foo ./dir` | Audit an AUR package or a local PKGBUILD directory (exit 2 on high findings) |
| `aurgus history` | Transactions from pacman's log; `info`, `rollback` and `undo` below |
| `aurgus --gendb` | Record current upstream commits of installed `-git` packages |

Options: `--aur` / `--repo` restrict an operation to one side; `--noreview`
skips the prompt for packages with no new findings; `--clean` builds from a
clean tree; `--nocheck` skips `check()`; `--devel` checks `-git` packages;
`--nosandbox` builds without isolation; `--buildoutput` shows the whole
build output. Each has a negated form (`--review`, `--noclean`, `--check`,
`--nodevel`, `--sandbox`, `--nobuildoutput`)
that overrides the configuration file. `--ignore` and pacman.conf's
`IgnorePkg` (globs included) are respected.

### The review prompt

```
==> Review: foo  [new: 12 days, no votes]
    changes since your last review (a1b2c3d4e5):
      PKGBUILD | 4 ++--
    [HIGH] PKGBUILD:23  downloads content and pipes it straight into a shell
           > curl -fsSL https://example.com/install.sh | bash
    [MED ] PKGBUILD:9   new download host since your last review: example.com
:: Build foo? [y/N/d/f] (d = diff, f = view files)
```

`d` shows the full `git diff` since the commit you last approved, `f` opens
the files in your pager. Approving records the commit; a package that has
not changed since is not asked about again.

### History and rollback

```
aurgus history              # last 20 transactions (history 50, history all)
aurgus history info 124     # what transaction 124 changed (or: info last)
aurgus history rollback 120 # back to the package versions right after 120
aurgus history undo         # revert the last transaction
```

The history is read from pacman's log, so it also covers what was done with
plain pacman before aurgus was installed. Ids count the transactions that
changed at least one package.

`rollback` returns to a state the system really was in: it reverts every
transaction after the given one, comparing against what is installed now.
Old versions come from pacman's cache and, for AUR packages, from the build
directories of aurgus, yay and paru. Repository packages that are no longer on disk are
looked up in the [Arch Linux Archive](https://archive.archlinux.org) and,
once you accept the plan, downloaded together with their signature, which
must verify against pacman's keyring or the rollback stops. If any file
cannot be found it lists them and changes nothing. You see the full plan
and are asked once; under `--noconfirm` it never proceeds.

The official archive only carries x86_64 packages, so on other
architectures there is no download fallback unless you set `archive` to a
mirror with the same layout.

AUR packages are never in an archive: they can only come from a build that
is still on disk. `-Sc` therefore keeps the installed and the previous
package of each one in `~/.cache/aurgus/pkg/` when it removes the build
directories (`-Scc` removes those too). If the old file of an AUR package
is gone anyway, the plan shows it as `keep` and asks whether to roll back
the rest without it; it was built against newer libraries than the ones
being restored, so it may need a rebuild. A missing *repository* package
is never skipped.

It reverts package versions only, not configuration files or whatever
install scripts migrated. Packages that have to be installed again become
explicitly installed, because the log does not record the install reason.
And the next `-Syu` will upgrade everything again unless you hold the
packages with `--ignore` or `IgnorePkg`.

## Configuration

`~/.config/aurgus/aurgus.conf` (or `$XDG_CONFIG_HOME/aurgus/aurgus.conf`),
`key = value`, created with:

```
mkdir -p ~/.config/aurgus && aurgus --gen-config > ~/.config/aurgus/aurgus.conf
```

| Key | Meaning | Default |
|---|---|---|
| `devel` | check `-git` packages on every upgrade | `false` |
| `review` | ask to review packages with no new findings | `true` |
| `clean` | `makepkg --cleanbuild` | `false` |
| `nocheck` | skip `check()` and checkdepends | `false` |
| `sandbox` | build inside a bubblewrap sandbox | `true` |
| `buildoutput` | show the whole output of sandboxed builds | `false` |
| `builddir` | where package bases are cloned and built | `~/.cache/aurgus/clone` |
| `sudo` | privilege elevation command (`doas`, `run0`...) | `sudo` |
| `pager` | pager for `f` in the review prompt | `$PAGER` or `less` |
| `archive` | package archive for `history rollback`; `none` disables it | Arch Linux Archive on x86_64, none elsewhere |

Precedence: command line > environment (`AURGUS_SUDO`, `PAGER`) > file >
defaults. Unknown keys only produce a warning.

## Files

| Path | Content |
|---|---|
| `~/.cache/aurgus/clone/` | Package clones and build output |
| `~/.cache/aurgus/pkg/` | AUR packages kept by `-Sc` for a rollback |
| `~/.cache/aurgus/archive/` | Packages downloaded from the archive for a rollback |
| `~/.cache/aurgus/index.tsv` | Local AUR index for search and completion |
| `~/.cache/aurgus/rpc-cache.json` | Cached RPC answers |
| `~/.local/state/aurgus/reviewed.json` | Commit and maintainer you approved per package base |
| `~/.local/state/aurgus/devel.json` | Upstream commits of built `-git` packages |

## Installation

From the AUR, either the prebuilt binary (x86_64 and aarch64, no Rust
toolchain needed) or the git version that builds from `master`:

```
aurgus -S aurgus-bin     # or: git clone https://aur.archlinux.org/aurgus-bin.git && makepkg -si
aurgus -S aurgus-git
```

Release tarballs with checksums are published at
<https://github.com/prietus/aurgus/releases>.

From this repository:

```
git clone https://github.com/prietus/aurgus.git
cd aurgus
makepkg -si
```

Or, once you have aurgus, with aurgus itself: `aurgus -S aurgus-git`.

Build dependencies: `cargo` (Rust stable). Runtime: `pacman`, `git`,
`coreutils`; optionally `sudo`/`doas`, `gnupg` and `bubblewrap` (for
isolated builds).

Shell completion for bash, zsh and fish is installed by the package. It
completes package names from the repos and the local AUR index without any
network access.

## What the audit is not

It is a set of regular expressions biased towards patterns seen in real AUR
malware, applied after undoing the simplest shell disguises. It is not a
shell interpreter: a determined author can still hide a command from it. It
reads the recipe, not the software, so it sees nothing inside an upstream
tarball or repository. It cannot prove a package safe, and it will
occasionally flag legitimate code (a setuid helper, a service enabled on
install). Read what it points at. The goal is to make sure the dangerous
line is the first one you see, not to replace reading.

## License

GPL-3.0-or-later.
