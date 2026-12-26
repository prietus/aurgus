# Audit corpus

Package directories that `aurgus audit` is measured against. `tests/corpus.rs`
runs the audit on each one and compares the most severe finding with
`expected.tsv`.

**Nothing here is real malware and nothing here should ever be built.** The
malicious cases are reconstructions of the *recipe* (PKGBUILD, install
script, shipped hook) from public incident reports, with every host replaced
by a reserved one (`*.invalid`, `192.0.2.0/24`), keys and tokens replaced by
placeholders, and "committed binaries" replaced by 64 bytes that only carry
the ELF magic.

| Directory | Content |
|---|---|
| `incidents/` | One case per shape seen in a reported AUR incident, July 2025 to October 2026 |
| `shapes/` | Generic attack techniques, one per case, independent of any incident |
| `benign/` | Ordinary packages, including the ones that look alarming and are not |

## What a result means

aurgus gives no verdict; `expected.tsv` records the most severe finding:

- `high`: the line is shown and an explicit "yes" is required; `--noconfirm`
  refuses to build. For a malicious case this is a detection.
- `medium` / `low`: the line is shown during review but nothing stops an
  unattended run. For a malicious case this is a weak detection at best.
- `none`: the audit says nothing. For a malicious case this is a miss.

For `benign/`, anything above `none` is noise the user has to read, and
`high` would be a false alarm.

`expected.tsv` is a record of current behaviour, misses included, not a
statement of what is acceptable. It measures the content of the recipe
alone: the signals aurgus adds on an update of a package you already
reviewed (new findings, new download host, maintainer changed) are not
exercised here.

## Sources

The incident cases follow the public reports on the aur-general mailing
list, the Arch Linux news items, and vendor write-ups (Sonatype, Corgea,
SafeDep, BleepingComputer), as collected in the incident survey of the traur
project (`docs/research/aur-incidents-2026.md`, MIT). Where a report quoted
the malicious lines they are used as quoted, defanged; where it only
described them, the case is a reconstruction of the described behaviour.

| Case | Incident |
|---|---|
| `chaos-rat-patch-source` | CHAOS RAT browser "patch" packages, July 2025 |
| `fake-chrome-launcher` | Fake Chrome with Spark RAT, July 2025 |
| `mdbtools-source-switch` | Hijacked `mdbtools`, October 2025 (payload in the upstream build files) |
| `plex-npm-dropper` | `plex-media-player` npm dropper, May 2026 |
| `atomic-arch-npm`, `-bun`, `-alpm-hook`, `-obfuscated` | "Atomic Arch" orphan takeovers, June 2026, waves 1 to 3 |
| `rc-defacement` | Shell rc defacement, June 2026 |
| `elf-validator-sudo`, `elf-linter-no-sudo` | Committed ELF wave, July to September 2026 |
| `storageexplorer-duplicate-source` | `storageexplorer-bin`, August 2026 |
| `xsnow-hidden-install` | `xsnow`, August 2026 |
| `hyprland-fixes-backdoor` | `hyprland-fixes`, August 2026 |
| `gentor-sudo-setup` | `gentor`, August 2026 |
| `dirtyblanket-curl-node`, `persistence-unit-linger` | DirtyBlanket worm, September 2026 |
| `backdoor-user` | `x11-qemu-validation`, September 2026 |
| `yyay-typosquat-toplevel` | AUR-helper typosquats, October 2026 |
