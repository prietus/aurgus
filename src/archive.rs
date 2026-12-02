//! Old repository packages from a package archive with the layout of the
//! Arch Linux Archive (`<base>/<first letter>/<name>/<file>` plus `.sig`),
//! used by `history rollback` when a file is no longer in the local caches.

use crate::rpc::{USER_AGENT, encode};
use crate::{config, pacman, util};
use anyhow::{Context, Result, bail};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

/// Only has x86_64 (and `any`) packages.
const OFFICIAL: &str = "https://archive.archlinux.org/packages";

pub struct Archive {
    agent: ureq::Agent,
    base: String,
    archs: Vec<String>,
}

/// A package file found in the archive.
pub struct Remote {
    pub file: String,
    url: String,
}

/// Where downloaded packages are kept (`history` also looks here).
pub fn dir() -> PathBuf {
    util::cache_dir().join("archive")
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%')
            .then(|| s.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(c) => {
                out.push(c);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Finds `<name>-<version>-<arch>.pkg.tar[.ext]` among the links of a
/// directory index. Returns (href as written, decoded file name).
fn pick(html: &str, name: &str, version: &str, archs: &[String]) -> Option<(String, String)> {
    let prefix = format!("{name}-{version}-");
    html.split("href=\"").skip(1).find_map(|chunk| {
        let href = chunk.split('"').next()?;
        let file = percent_decode(href);
        let (arch, ext) = file.strip_prefix(&prefix)?.split_once(".pkg.tar")?;
        let wanted = arch == "any" || archs.iter().any(|a| a == arch);
        // ".zst" is a package; ".zst.sig" is not.
        (wanted && !file.contains('/') && ext.matches('.').count() <= 1)
            .then(|| (href.to_string(), file))
    })
}

impl Archive {
    /// `None` when no archive applies: disabled in the configuration, or not
    /// configured on an architecture the official one does not carry.
    pub fn new() -> Option<Self> {
        let archs = pacman::conf("Architecture", None);
        let base = match config::get().archive.as_deref() {
            Some("none" | "off" | "false") => return None,
            Some(url) => url.trim_end_matches('/').to_string(),
            None if archs.iter().any(|a| a == "x86_64") => OFFICIAL.to_string(),
            None => return None,
        };
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(60))
            .build();
        Some(Self { agent, base, archs })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    fn get(&self, url: &str) -> Result<Option<ureq::Response>> {
        match self.agent.get(url).set("User-Agent", USER_AGENT).call() {
            Ok(r) => Ok(Some(r)),
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(ureq::Error::Status(code, _)) => bail!("HTTP {code} for {url}"),
            Err(e) => bail!("{url}: {e}"),
        }
    }

    /// Looks `name` at exactly `version` up in the archive's index.
    pub fn find(&self, name: &str, version: &str) -> Result<Option<Remote>> {
        let Some(first) = name.chars().next() else {
            return Ok(None);
        };
        let dir = format!("{}/{first}/{}/", self.base, encode(name));
        let Some(resp) = self.get(&dir)? else {
            return Ok(None);
        };
        let html = resp
            .into_string()
            .with_context(|| format!("reading {dir}"))?;
        Ok(
            pick(&html, name, version, &self.archs).map(|(href, file)| Remote {
                file,
                url: format!("{dir}{href}"),
            }),
        )
    }

    fn save(&self, url: &str, dest: &std::path::Path) -> Result<()> {
        let resp = self
            .get(url)?
            .with_context(|| format!("{url} is not in the archive"))?;
        let part = dest.with_extension("part");
        let mut out = std::fs::File::create(&part)?;
        std::io::copy(&mut resp.into_reader(), &mut out)
            .with_context(|| format!("downloading {url}"))?;
        std::fs::rename(&part, dest)?;
        Ok(())
    }

    /// Downloads the package and its signature and verifies the signature
    /// against pacman's keyring. An archive is just a mirror: the signature
    /// is what makes the file trustworthy, so it is never optional here
    /// (pacman on its own accepts unsigned local files).
    pub fn fetch(&self, remote: &Remote) -> Result<PathBuf> {
        let dir = dir();
        std::fs::create_dir_all(&dir)?;
        let pkg = dir.join(&remote.file);
        let sig = dir.join(format!("{}.sig", remote.file));
        let fail = |e: anyhow::Error| {
            let _ = std::fs::remove_file(&pkg);
            let _ = std::fs::remove_file(&sig);
            e
        };
        self.save(&format!("{}.sig", remote.url), &sig)
            .and_then(|()| self.save(&remote.url, &pkg))
            .map_err(fail)?;
        let out = Command::new("pacman-key")
            .arg("--verify")
            .arg(&sig)
            .arg(&pkg)
            .env("LC_ALL", "C")
            .output()
            .context("failed to run pacman-key")?;
        if !out.status.success() {
            return Err(fail(anyhow::anyhow!(
                "the signature of {} is not valid or not trusted; the file was deleted\n{}",
                remote.file,
                String::from_utf8_lossy(&out.stderr).trim_end()
            )));
        }
        Ok(pkg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_package_link() {
        let html = r#"<a href="../">../</a>
<a href="jemalloc-1%3A5.3.1-3-x86_64.pkg.tar.zst">x</a>
<a href="jemalloc-1%3A5.4.0-1-x86_64.pkg.tar.zst.sig">x</a>
<a href="jemalloc-1%3A5.4.0-1-aarch64.pkg.tar.xz">x</a>
<a href="jemalloc-1%3A5.4.0-1-x86_64.pkg.tar.zst">x</a>"#;
        let archs = ["x86_64".to_string()];
        assert_eq!(
            pick(html, "jemalloc", "1:5.4.0-1", &archs),
            Some((
                "jemalloc-1%3A5.4.0-1-x86_64.pkg.tar.zst".to_string(),
                "jemalloc-1:5.4.0-1-x86_64.pkg.tar.zst".to_string()
            ))
        );
        assert_eq!(pick(html, "jemalloc", "1:5.4.0-2", &archs), None);
        // "5.4.0-1" must not match "5.4.0-10".
        let html = r#"<a href="foo-5.4.0-10-any.pkg.tar.zst">x</a>"#;
        assert_eq!(pick(html, "foo", "5.4.0-1", &archs), None);
        assert!(pick(html, "foo", "5.4.0-10", &archs).is_some());
        assert_eq!(percent_decode("gtk2%2Bextra%"), "gtk2+extra%");
    }

    /// Real download and signature check. Needs the network and pacman's
    /// keyring, so it only runs on request:
    /// `AURGUS_TEST_PKG="name version" cargo test -- --ignored`
    #[test]
    #[ignore]
    fn downloads_and_verifies() {
        let spec = std::env::var("AURGUS_TEST_PKG").expect("set AURGUS_TEST_PKG=\"name version\"");
        let (name, version) = spec.split_once(' ').expect("name and version");
        let a = Archive::new().expect("no archive applies to this machine");
        let r = a.find(name, version).unwrap().expect("not in the archive");
        let pkg = a.fetch(&r).unwrap();
        assert!(pkg.is_file());
        assert!(pkg.with_file_name(format!("{}.sig", r.file)).is_file());
    }
}
