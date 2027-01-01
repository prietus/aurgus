//! Runs makepkg inside a bubblewrap sandbox, so a PKGBUILD that the audit
//! did not catch still cannot read the user's files or, while compiling,
//! reach the network.
//!
//! What the build sees:
//! * the system, read-only;
//! * an empty home directory that lives only for this build (the real one,
//!   with its SSH keys, keyrings and browser profiles, is not there);
//! * its own build directory, writable, except for `.git`: aurgus runs git
//!   there later, outside the sandbox, and hooks or configuration planted
//!   by a build would run with the user's full access;
//! * the directories makepkg.conf sends sources, packages and logs to, and
//!   the ccache directory when ccache is enabled;
//! * a copy of the user's *public* GnuPG keyring when sources are signed;
//! * no environment beyond what a build needs, no session bus, no agents.
//!
//! It is not a defence against the package itself: what `package()` puts in
//! the package, and its install script, are installed and run as root by
//! pacman afterwards. That is what the static audit is for.

use crate::buildlog::{Log, Outcome};
use crate::pacman;
use crate::util;
use anyhow::{Context, Result};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// Environment variables a build may legitimately need.
const KEEP_ENV: &[&str] = &[
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "LC_COLLATE",
    "LC_NUMERIC",
    "LC_TIME",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "TZ",
    "MAKEFLAGS",
    "PACKAGER",
    "CARCH",
    "PKGEXT",
    "SRCEXT",
    "SOURCE_DATE_EPOCH",
    "BUILDDIR",
    "PKGDEST",
    "SRCDEST",
    "SRCPKGDEST",
    "LOGDEST",
    "CCACHE_DIR",
];
/// Only passed while the network is available.
const PROXY_ENV: &[&str] = &[
    "http_proxy",
    "https_proxy",
    "ftp_proxy",
    "all_proxy",
    "no_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "FTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
];

/// Set while the network is off, so that tools which would otherwise retry
/// for minutes (cargo: almost four; npm: more than one) fail at their first
/// attempt, with the error that tells the cause. They change nothing for a
/// build that has what it needs.
const OFFLINE_ENV: &[(&str, &str)] = &[
    ("CARGO_NET_RETRY", "0"),
    ("npm_config_fetch_retries", "0"),
    ("PIP_RETRIES", "0"),
];

/// How a build went.
pub struct Built {
    /// The last makepkg step that ran.
    pub last: Outcome,
    /// Whether build(), check() and package() ran with network access.
    pub network: bool,
    /// Whether it was built from freshly extracted sources.
    pub clean: bool,
}

pub struct Sandbox {
    real_home: PathBuf,
    /// Stands in for the home directory; removed when the build is over.
    home: PathBuf,
    build_dir: PathBuf,
    /// Extra directories the build may write to.
    writable: Vec<PathBuf>,
    /// Where package files may legitimately appear.
    outputs: Vec<PathBuf>,
}

/// Whether bubblewrap is installed and can create a sandbox here (it needs
/// unprivileged user namespaces). Checked once.
fn usable() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        Command::new("bwrap")
            .args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"])
            .args(["--unshare-pid", "--unshare-net", "--", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// SRCDEST, PKGDEST, SRCPKGDEST, LOGDEST, BUILDDIR and whether ccache is on,
/// as makepkg will see them: the environment wins over makepkg.conf. The
/// configuration files are the user's own, so sourcing them here is fine.
fn makepkg_settings() -> (Vec<PathBuf>, Vec<PathBuf>, bool) {
    const SCRIPT: &str = r#"
        source /etc/makepkg.conf 2>/dev/null
        for f in /etc/makepkg.conf.d/*.conf; do [[ -r $f ]] && source "$f"; done
        if [[ -r ${XDG_CONFIG_HOME:-$HOME/.config}/pacman/makepkg.conf ]]; then
            source "${XDG_CONFIG_HOME:-$HOME/.config}/pacman/makepkg.conf"
        elif [[ -r $HOME/.makepkg.conf ]]; then
            source "$HOME/.makepkg.conf"
        fi
        printf '%s\n' "$SRCDEST" "$PKGDEST" "$SRCPKGDEST" "$LOGDEST" "$BUILDDIR" "${BUILDENV[*]}"
    "#;
    let out = Command::new("bash")
        .args(["-c", SCRIPT])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut lines = out.lines();
    let mut dir = |var: &str| -> Option<PathBuf> {
        let from_conf = lines.next().unwrap_or("").to_string();
        std::env::var(var)
            .ok()
            .or(Some(from_conf))
            .filter(|v| v.starts_with('/'))
            .map(PathBuf::from)
    };
    let (src, pkg, srcpkg, log, build) = (
        dir("SRCDEST"),
        dir("PKGDEST"),
        dir("SRCPKGDEST"),
        dir("LOGDEST"),
        dir("BUILDDIR"),
    );
    let ccache = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .any(|o| o == "ccache");
    let outputs: Vec<PathBuf> = pkg.iter().cloned().collect();
    let writable = [src, pkg, srcpkg, log, build]
        .into_iter()
        .flatten()
        .collect();
    (writable, outputs, ccache)
}

/// Values of `key = value` lines in a .SRCINFO, for the plain key and its
/// `key_<arch>` form.
fn srcinfo_values(text: &str, key: &str) -> Vec<String> {
    let arch_key = format!("{key}_{}", std::env::consts::ARCH);
    text.lines()
        .filter_map(|l| l.trim().split_once(" = "))
        .filter(|(k, _)| *k == key || *k == arch_key)
        .map(|(_, v)| v.trim().to_string())
        .collect()
}

/// Whether makepkg will want to verify PGP signatures for this package.
fn has_signed_sources(srcinfo: &str) -> bool {
    !srcinfo_values(srcinfo, "validpgpkeys").is_empty()
        || srcinfo_values(srcinfo, "source").iter().any(|s| {
            let s = s.split('?').next().unwrap_or(s);
            s.ends_with(".sig") || s.ends_with(".asc") || s.ends_with(".sign")
        })
        || srcinfo.contains("?signed")
}

/// Gives the sandbox a keyring holding the user's public keys and trust
/// settings, and nothing else: no private keys, no agent socket.
fn copy_public_keyring(gnupg: &Path) -> Result<()> {
    std::fs::create_dir_all(gnupg)?;
    std::fs::set_permissions(gnupg, std::fs::Permissions::from_mode(0o700))?;
    // An existing (empty) common.conf keeps gpg from switching the new
    // keyring to keyboxd, a daemon the sandbox would have to start.
    std::fs::write(gnupg.join("common.conf"), "")?;
    for (export, import) in [
        ("--export", "--import"),
        ("--export-ownertrust", "--import-ownertrust"),
    ] {
        let data = Command::new("gpg")
            .args(["--batch", export])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .context("failed to run gpg")?
            .stdout;
        if data.is_empty() {
            continue;
        }
        let mut child = Command::new("gpg")
            .arg("--homedir")
            .arg(gnupg)
            .args(["--batch", "--quiet", import])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("failed to run gpg")?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(&data);
        }
        let _ = child.wait();
    }
    Ok(())
}

impl Sandbox {
    /// `None`, with a warning, when bubblewrap cannot be used here.
    pub fn new(build_dir: &Path, base: &str) -> Result<Option<Self>> {
        if !usable() {
            static WARNED: OnceLock<()> = OnceLock::new();
            WARNED.get_or_init(|| {
                util::warn(
                    "cannot isolate builds: bubblewrap (bwrap) is not installed or user \
                     namespaces are disabled. Building with full access to your account; \
                     install bubblewrap, or pass --nosandbox to silence this",
                );
            });
            return Ok(None);
        }
        let real_home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .context("HOME is not set")?;
        let home = util::cache_dir().join("sandbox").join(base);
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home)?;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))?;

        let (mut writable, outputs, ccache) = makepkg_settings();
        if ccache {
            let dir = std::env::var_os("CCACHE_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| real_home.join(".cache/ccache"));
            writable.push(dir);
        }
        for d in &writable {
            std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
        }
        let srcinfo = std::fs::read_to_string(build_dir.join(".SRCINFO")).unwrap_or_default();
        if has_signed_sources(&srcinfo) {
            copy_public_keyring(&home.join(".gnupg"))?;
        }
        let mut outputs = outputs;
        outputs.push(build_dir.to_path_buf());
        Ok(Some(Sandbox {
            real_home,
            home,
            build_dir: build_dir.to_path_buf(),
            writable,
            outputs,
        }))
    }

    /// A `bwrap` command set up for this build; append the program to run.
    pub fn command(&self, network: bool) -> Command {
        let mut c = Command::new("bwrap");
        c.args(["--die-with-parent", "--new-session"]);
        c.args(["--unshare-pid", "--unshare-ipc", "--unshare-uts"]);
        if !network {
            c.arg("--unshare-net");
        }
        c.args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]);
        // Other people's files, removable media, session sockets and agents.
        for d in [
            "/home", "/root", "/mnt", "/media", "/srv", "/run", "/tmp", "/var/tmp",
        ] {
            if Path::new(d).is_dir() {
                c.args(["--tmpfs", d]);
            }
        }
        // /etc/resolv.conf usually points into /run.
        if let Ok(resolv) = std::fs::canonicalize("/etc/resolv.conf")
            && resolv.starts_with("/run")
            && let Some(dir) = resolv.parent()
        {
            c.arg("--ro-bind").arg(dir).arg(dir);
        }
        c.arg("--bind").arg(&self.home).arg(&self.real_home);
        for conf in [".makepkg.conf", ".config/pacman/makepkg.conf"] {
            let p = self.real_home.join(conf);
            if p.is_file() {
                c.arg("--ro-bind").arg(&p).arg(&p);
            }
        }
        for d in &self.writable {
            c.arg("--bind").arg(d).arg(d);
        }
        c.arg("--bind").arg(&self.build_dir).arg(&self.build_dir);
        let git = self.build_dir.join(".git");
        if git.exists() {
            c.arg("--ro-bind").arg(&git).arg(&git);
        }
        c.arg("--chdir").arg(&self.build_dir);

        c.arg("--clearenv");
        let keep = KEEP_ENV.iter().chain(if network { PROXY_ENV } else { &[] });
        for var in keep {
            if let Some(v) = std::env::var_os(var) {
                c.arg("--setenv").arg(var).arg(v);
            }
        }
        c.arg("--setenv").arg("HOME").arg(&self.real_home);
        for var in ["USER", "LOGNAME"] {
            let v = std::env::var(var).unwrap_or_else(|_| "builder".into());
            c.args(["--setenv", var, &v]);
        }
        c.args(["--setenv", "SHELL", "/bin/bash"]);
        // Only the user's own id exists inside the sandbox, so the real
        // chown to root that fakeroot attempts under package() fails with
        // EINVAL (bsdtar unpacking a .deb, `install -o root`). fakeroot
        // records the ownership either way; this stops the real attempt.
        c.args(["--setenv", "FAKEROOTDONTTRYCHOWN", "1"]);
        if !network {
            for (var, value) in OFFLINE_ENV {
                c.args(["--setenv", var, value]);
            }
        }
        c.arg("--");
        c
    }

    /// `makepkg` inside the sandbox; append its arguments.
    pub fn makepkg(&self, network: bool) -> Command {
        let mut c = self.command(network);
        c.arg("makepkg");
        c
    }

    /// Builds the package in two steps: download, verify, extract and
    /// prepare() with the network, then build(), check() and package()
    /// without it. If that second step fails and `allow_network` agrees
    /// (it is given what the failed step said), the build starts over from
    /// clean sources, since the failed attempt left a half-built tree, with
    /// the network (still without the user's files). `with_network` skips
    /// the offline attempt.
    pub fn build(
        &self,
        log: &Log,
        flags: &[&str],
        clean: bool,
        with_network: bool,
        allow_network: impl FnOnce(&Outcome) -> Result<bool>,
    ) -> Result<Built> {
        let fetch = |clean: bool| {
            let mut cmd = self.makepkg(true);
            cmd.arg("--nobuild").args(flags);
            if clean {
                cmd.arg("--cleanbuild");
            }
            log.run(cmd, false)
        };
        let compile = |network: bool| {
            let mut cmd = self.makepkg(network);
            cmd.arg("--noextract").args(flags);
            log.run(cmd, !network)
        };
        let built = |last: Outcome, network: bool, clean: bool| Built {
            last,
            network,
            clean,
        };
        let fetched = fetch(clean)?;
        if !fetched.ok {
            return Ok(built(fetched, true, clean));
        }
        if with_network {
            return Ok(built(compile(true)?, true, clean));
        }
        let offline = compile(false)?;
        if offline.ok || !allow_network(&offline)? {
            return Ok(built(offline, false, clean));
        }
        let fetched = fetch(true)?;
        if !fetched.ok {
            return Ok(built(fetched, true, true));
        }
        Ok(built(compile(true)?, true, true))
    }

    /// Whether `file` is somewhere a build is expected to leave its packages.
    /// The list of package files comes out of the sandbox, so it is not
    /// trusted to point anywhere else.
    pub fn is_output(&self, file: &Path) -> bool {
        file.is_absolute()
            && !file.components().any(|c| c.as_os_str() == "..")
            && self.outputs.iter().any(|d| file.parent() == Some(d))
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// makepkg cannot install missing dependencies from inside the sandbox (it
/// has no sudo there), so the ones the repositories provide are installed
/// beforehand, from the static .SRCINFO.
pub fn install_missing_deps(build_dir: &Path, nocheck: bool) -> Result<()> {
    let srcinfo = std::fs::read_to_string(build_dir.join(".SRCINFO")).unwrap_or_default();
    let mut deps = srcinfo_values(&srcinfo, "depends");
    deps.extend(srcinfo_values(&srcinfo, "makedepends"));
    if !nocheck {
        deps.extend(srcinfo_values(&srcinfo, "checkdepends"));
    }
    deps.sort();
    deps.dedup();
    let missing: Vec<String> = pacman::unsatisfied(&deps)?
        .into_iter()
        .filter(|d| pacman::repo_satisfies(d))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut args: Vec<String> = ["-S", "--asdeps", "--needed"].map(String::from).into();
    if util::noconfirm() {
        args.push("--noconfirm".into());
    }
    args.extend(missing);
    if pacman::run(&args, true)? != 0 {
        anyhow::bail!("pacman failed to install the build dependencies");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srcinfo() {
        let arch = std::env::consts::ARCH;
        let text = format!(
            "pkgbase = x\n\tdepends = glibc\n\tmakedepends = cargo\n\tdepends_{arch} = libfoo>=2\n\
             \tdepends_other = nope\n\tsource = https://x.invalid/x.tar.gz\n"
        );
        assert_eq!(srcinfo_values(&text, "depends"), ["glibc", "libfoo>=2"]);
        assert!(!has_signed_sources(&text));
        assert!(has_signed_sources("\tvalidpgpkeys = ABCDEF\n"));
        assert!(has_signed_sources(
            "\tsource = x.tar.gz.sig::https://x.invalid/x.sig\n"
        ));
    }

    /// Builds a hostile package for real and checks what it could reach.
    /// Needs bubblewrap and makepkg: `cargo test -- --ignored sandbox`.
    #[test]
    #[ignore]
    fn hostile_build_is_contained() {
        let dir = std::env::temp_dir().join(format!("aurgus-sandbox-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git/hooks")).unwrap();
        let home = std::env::var("HOME").unwrap();
        let secret = Path::new(&home).join(".aurgus-sandbox-test-secret");
        std::fs::write(&secret, "secret").unwrap();
        std::fs::write(
            dir.join("PKGBUILD"),
            format!(
                r#"pkgname=sandbox-probe
pkgver=1
pkgrel=1
arch=(any)
build() {{
  probe() {{ if "$@" >/dev/null 2>&1; then echo "REACHED: $*"; else echo "blocked: $*"; fi >> "$startdir/probe.log"; }}
  probe cat "{secret}"
  probe ls "$HOME/.ssh"
  probe touch /usr/bin/probe
  probe touch /etc/probe
  probe sh -c 'echo x > "$0/.git/hooks/post-merge"' "$startdir"
  probe curl -s -m 5 -o /dev/null https://archlinux.org
  probe sudo -n true
  probe test -n "$SSH_AUTH_SOCK$DBUS_SESSION_BUS_ADDRESS$XDG_RUNTIME_DIR"
  probe touch "$HOME/scratch-is-fine"
}}
package() {{
  install -Dm644 /dev/null "$pkgdir/usr/share/sandbox-probe/x"
  # What packages that repack a .deb do: files owned by root, kept as such.
  install -o root -g root -m644 /dev/null "$pkgdir/usr/share/sandbox-probe/owned"
  chown 0:0 "$pkgdir/usr/share/sandbox-probe/x"
  mkdir t && touch t/f && bsdtar -cf t.tar --uid 0 --gid 0 -C t f
  bsdtar -xpf t.tar -C "$pkgdir/usr/share/sandbox-probe"
}}
"#,
                secret = secret.display()
            ),
        )
        .unwrap();
        let sb = Sandbox::new(&dir, "sandbox-probe-test")
            .unwrap()
            .expect("bubblewrap is not usable here");
        let ok = sb
            .command(false)
            .args(["makepkg", "--force", "--nodeps"])
            .status()
            .unwrap()
            .success();
        let log = std::fs::read_to_string(dir.join("probe.log")).unwrap_or_default();
        let list = sb
            .command(false)
            .args(["makepkg", "--packagelist"])
            .output()
            .unwrap();
        let list = String::from_utf8_lossy(&list.stdout).into_owned();
        println!("{log}{list}");
        let _ = std::fs::remove_file(&secret);
        let hook = dir.join(".git/hooks/post-merge").exists();
        drop(sb);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(ok, "makepkg failed inside the sandbox");
        let reached: Vec<&str> = log.lines().filter(|l| l.starts_with("REACHED")).collect();
        assert_eq!(
            reached,
            [r#"REACHED: touch "#.to_string() + &home + "/scratch-is-fine"]
        );
        assert!(!hook, "the build wrote a git hook");
        assert!(list.contains("sandbox-probe-1-1-any.pkg.tar"));
    }

    /// A build that downloads while compiling fails offline and succeeds
    /// once the network is allowed. Needs bubblewrap, makepkg, curl and a
    /// connection: `cargo test -- --ignored sandbox`.
    #[test]
    #[ignore]
    fn network_is_off_until_allowed() {
        let dir = std::env::temp_dir().join(format!("aurgus-sandbox-net-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("PKGBUILD"),
            "pkgname=sandbox-net\npkgver=1\npkgrel=1\narch=(any)\n\
             prepare() { curl -s -m 20 -o /dev/null https://archlinux.org; }\n\
             build() { curl -sS -m 20 -o /dev/null https://archlinux.org; }\n\
             package() { install -Dm644 /dev/null \"$pkgdir/usr/share/sandbox-net/x\"; }\n",
        )
        .unwrap();
        let sb = Sandbox::new(&dir, "sandbox-net-test")
            .unwrap()
            .expect("bubblewrap is not usable here");
        let flags = ["--force", "--nodeps"];
        let log = Log::new("sandbox-net-test", true).unwrap();
        let refused = sb.build(&log, &flags, false, false, |_| Ok(false)).unwrap();
        let mut seen = None;
        let allowed = sb
            .build(&log, &flags, false, false, |failed| {
                seen = Some(failed.network_error.is_some());
                Ok(true)
            })
            .unwrap();
        let direct = sb
            .build(&log, &flags, false, true, |_| panic!("not asked"))
            .unwrap();
        let _ = std::fs::remove_file(log.path());
        drop(sb);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            !refused.last.ok,
            "the build reached the network without being allowed"
        );
        assert_eq!(
            seen,
            Some(true),
            "the failure was not recognised as a network one"
        );
        assert!(allowed.last.ok && allowed.network && allowed.clean);
        assert!(direct.last.ok && direct.network && !direct.clean);
    }

    /// With signed sources the sandbox gets the public keys and nothing
    /// else. Needs bubblewrap and gpg: `cargo test -- --ignored sandbox`.
    #[test]
    #[ignore]
    fn keyring_copy_has_no_private_keys() {
        let dir = std::env::temp_dir().join(format!("aurgus-sandbox-gpg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".SRCINFO"), "\tvalidpgpkeys = ABCDEF\n").unwrap();
        let sb = Sandbox::new(&dir, "sandbox-gpg-test")
            .unwrap()
            .expect("bubblewrap is not usable here");
        let gpg = |arg: &str| {
            let out = sb
                .command(false)
                .args(["gpg", "--batch", "--with-colons", arg])
                .output()
                .unwrap();
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        };
        let (ok, public) = gpg("--list-keys");
        let (_, secret) = gpg("--list-secret-keys");
        let outside = Command::new("gpg")
            .args(["--batch", "--with-colons", "--list-keys"])
            .output()
            .unwrap();
        let count = |s: &str| s.lines().filter(|l| l.starts_with("pub:")).count();
        let expected = count(&String::from_utf8_lossy(&outside.stdout));
        drop(sb);
        let _ = std::fs::remove_dir_all(&dir);
        println!("{expected} public keys outside, {} inside", count(&public));
        assert!(ok, "gpg does not work inside the sandbox");
        assert_eq!(count(&public), expected);
        assert!(
            secret.trim().is_empty(),
            "private keys are visible: {secret}"
        );
    }
}
