//! Typosquat check: is the package the user asked for a recent, unvoted
//! near-copy of the name of a well-known one?
//!
//! The October 2026 wave published hundreds of these (`yyay`, `paur`,
//! `bfave-bin`, `dropbpx`...), each reusing the real package's sources so
//! that everything else about it looked right. A name is all there is to go
//! on, so this only ever asks; it never decides.

use crate::rpc::AurPkg;
use crate::util::now;
use std::collections::HashSet;

/// AUR packages with at least this many votes count as well known; short
/// names collide by chance far more often, so they need many more.
const WELL_KNOWN_VOTES: u32 = 100;
const WELL_KNOWN_SHORT_VOTES: u32 = 500;
/// Marks a name from the sync repositories (they carry no votes).
const REPO: u32 = u32::MAX;
const SUFFIXES: &[&str] = &[
    "-bin",
    "-git",
    "-stable",
    "-nightly",
    "-beta",
    "-dev",
    "-appimage",
    "-lts",
];

/// A package that people already use is not a lookalike of anything, and
/// typosquats are found and deleted within days: only packages a few months
/// old with almost no votes are worth asking about.
fn could_be_squat(p: &AurPkg) -> bool {
    let age_days = now().saturating_sub(p.first_submitted) / 86400;
    p.num_votes < 5 && p.popularity < 0.2 && (p.first_submitted == 0 || age_days < 90)
}

/// "brave-bin" -> "brave"
fn family(name: &str) -> &str {
    SUFFIXES
        .iter()
        .find_map(|s| name.strip_suffix(s))
        .filter(|b| !b.is_empty())
        .unwrap_or(name)
}

/// Without separators: "exodus-wallet" and "exoduswallet" are the same.
fn squash(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn without_digits(s: &str) -> String {
    s.chars().filter(|c| !c.is_ascii_digit()).collect()
}

/// Keys next to each other on a QWERTY keyboard.
fn adjacent_keys(a: char, b: char) -> bool {
    const ROWS: [&str; 3] = ["qwertyuiop", "asdfghjkl", "zxcvbnm"];
    let pos = |c: char| {
        ROWS.iter()
            .enumerate()
            .find_map(|(r, row)| row.find(c).map(|i| (r, i)))
    };
    let (Some((ra, ia)), Some((rb, ib))) = (pos(a), pos(b)) else {
        return false;
    };
    match ra.abs_diff(rb) {
        0 => ia.abs_diff(ib) == 1,
        // Each row sits half a key to the right of the one above it.
        1 => {
            let (upper, lower) = if ra < rb { (ia, ib) } else { (ib, ia) };
            upper == lower || upper == lower + 1
        }
        _ => false,
    }
}

/// Whether `typed` is `real` with exactly one slip of the kind people make
/// when typing a name: two letters swapped, a letter missing or doubled, a
/// neighbouring key, or one vowel for another. Deliberately not "any edit":
/// `bups`/`bup` or `klack`/`slack` are different names, not typos.
fn one_slip(typed: &str, real: &str) -> bool {
    let (t, r): (Vec<char>, Vec<char>) = (typed.chars().collect(), real.chars().collect());
    let Some(i) = t.iter().zip(&r).position(|(a, b)| a != b) else {
        // One is a prefix of the other: a missing or doubled last letter.
        return (r.len() == t.len() + 1)
            || (t.len() == r.len() + 1 && t.len() >= 2 && t[t.len() - 1] == t[t.len() - 2]);
    };
    let vowel = |c: char| "aeiou".contains(c);
    if t.len() == r.len() {
        if t[i + 1..] == r[i + 1..] {
            return adjacent_keys(t[i], r[i]) || (vowel(t[i]) && vowel(r[i]));
        }
        return i + 1 < t.len() && t[i] == r[i + 1] && t[i + 1] == r[i] && t[i + 2..] == r[i + 2..];
    }
    if r.len() == t.len() + 1 {
        return t[i..] == r[i + 1..];
    }
    // A doubled letter: the extra one repeats the letter before it.
    t.len() == r.len() + 1 && t[i + 1..] == r[i..] && i > 0 && t[i] == t[i - 1]
}

/// Whether `name` could be mistaken for `known`.
#[cfg(test)]
fn resembles(name: &str, known: &str) -> bool {
    similar(name, &squash(family(name)), known, &squash(family(known)))
}

/// `n` and `k` are the squashed family names of `name` and `known`.
fn similar(name: &str, n: &str, known: &str, k: &str) -> bool {
    // Cheap rejection first: this runs against every well-known name.
    if n.len().abs_diff(k.len()) > 1 && name.len().abs_diff(known.len()) > 2 {
        return false;
    }
    if name == known {
        return false;
    }
    if n == k {
        // Same family ("foo-git" next to "foo-bin") unless only the
        // separators differ ("brave--bin", "exoduswallet").
        return squash(name) == squash(known);
    }
    // "php82"/"php83", "python2-x"/"python-x", "ffmpeg4.4"/"ffmpeg" are
    // versions of each other, not typos.
    if without_digits(n) == without_digits(k) || n.chars().count() < 2 {
        return false;
    }
    // The family names, or the full names when the slip is in the suffix
    // ("heroic-games-launcher-bun").
    one_slip(n, k) || one_slip(&squash(name), &squash(known))
}

/// The names a typosquat would imitate: AUR packages with many votes and
/// everything in the sync repositories.
pub struct Known {
    /// (name, squashed family name, votes; repository packages sort first)
    names: Vec<(String, String, u32)>,
}

impl Known {
    pub fn new(aur: impl IntoIterator<Item = (String, u32)>, repo: &HashSet<String>) -> Self {
        let mut names: Vec<(String, String, u32)> = aur
            .into_iter()
            .filter(|(n, _)| !repo.contains(n))
            .chain(repo.iter().map(|n| (n.clone(), REPO)))
            .map(|(n, v)| {
                let fam = squash(family(&n));
                (n, fam, v)
            })
            .filter(|(_, fam, v)| match fam.chars().count() {
                0..=3 => *v != REPO && *v >= WELL_KNOWN_SHORT_VOTES,
                4 => *v >= WELL_KNOWN_SHORT_VOTES,
                _ => *v >= WELL_KNOWN_VOTES,
            })
            .collect();
        names.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
        Known { names }
    }

    /// From the local AUR index and the sync databases; `None` when there
    /// is no index to compare against.
    pub fn load() -> Option<Self> {
        let all = crate::meta::all()?;
        let repo = crate::pacman::sync_names().unwrap_or_default();
        Some(Self::new(
            all.into_iter().map(|p| (p.name, p.num_votes)),
            &repo,
        ))
    }

    /// Up to three well-known names that `pkg` resembles, best known first.
    pub fn lookalikes(&self, pkg: &AurPkg) -> Vec<String> {
        if !could_be_squat(pkg) {
            return Vec::new();
        }
        let fam = squash(family(&pkg.name));
        self.names
            .iter()
            .filter(|(k, kfam, _)| similar(&pkg.name, &fam, k, kfam))
            .take(3)
            .map(|(k, _, _)| k.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typos_and_families() {
        assert!(adjacent_keys('r', 'f') && adjacent_keys('o', 'p') && adjacent_keys('z', 's'));
        assert!(!adjacent_keys('k', 's') && !adjacent_keys('q', 'z'));
        // Names from the 2026 typosquat waves.
        for (squat, real) in [
            ("yyay", "yay"),
            ("ya", "yay"),
            ("ay", "yay"),
            ("paur", "paru"),
            ("apru", "paru"),
            ("aru", "paru"),
            ("bfave-bin", "brave-bin"),
            ("brave--bin", "brave-bin"),
            ("brsve-origin-bin", "brave-origin-bin"),
            ("dropbpx", "dropbox"),
            ("droopbox", "dropbox"),
            ("exodas", "exodus"),
            ("exouds", "exodus"),
            ("exoduswallet", "exodus-wallet"),
            ("atomicwalet", "atomic-wallet"),
            ("heroic-games-launcher-bun", "heroic-games-launcher-bin"),
        ] {
            assert!(resembles(squat, real), "{squat} / {real}");
        }
        // Ordinary neighbours.
        for (a, b) in [
            ("yay-git", "yay-bin"),
            ("yay-bin", "yay"),
            ("php82", "php83"),
            ("python2-requests", "python-requests"),
            ("ffmpeg4.4", "ffmpeg"),
            ("gtk3", "gtk4"),
            ("firefox", "firefox"),
            ("neovim-qt", "neovim"),
            ("ripgrep-all", "ripgrep"),
            ("x", "xz"),
            ("bups", "bup"),
            ("klack", "slack"),
            ("geezer", "deezer"),
            ("khelm", "helm"),
            ("lazydocker", "easydocker"),
            ("pdfjuicer", "pdfslicer"),
        ] {
            assert!(!resembles(a, b), "{a} / {b}");
        }
    }

    #[test]
    fn only_young_unvoted_packages() {
        let repo: HashSet<String> = ["firefox".to_string()].into();
        let known = Known::new([("yay".to_string(), 2000), ("yaz".to_string(), 30)], &repo);
        let mut p = AurPkg {
            name: "yyay".into(),
            first_submitted: now() - 3 * 86400,
            ..Default::default()
        };
        assert_eq!(known.lookalikes(&p), ["yay"]);
        p.name = "yaaz".into();
        assert!(known.lookalikes(&p).is_empty());
        p.name = "firefoxx".into();
        assert_eq!(known.lookalikes(&p), ["firefox"]);
        p.num_votes = 40;
        assert!(known.lookalikes(&p).is_empty());
        p.num_votes = 0;
        p.first_submitted = now() - 800 * 86400;
        assert!(known.lookalikes(&p).is_empty());
    }

    /// Measurement, not a check: how many packages of the local AUR index
    /// would be asked about.
    /// `cargo test --release -- --ignored lookalike --nocapture`
    #[test]
    #[ignore]
    fn rate_on_local_index() {
        let all = crate::meta::all().expect("no local AUR index: run aurgus -Sy");
        let known = Known::load().unwrap();
        let young = all.iter().filter(|p| could_be_squat(p)).count();
        let mut flagged = 0;
        for p in &all {
            let hits = known.lookalikes(p);
            if !hits.is_empty() {
                flagged += 1;
                println!("{:<40} ~ {}", p.name, hits.join(", "));
            }
        }
        println!(
            "{} packages, {young} young and unvoted, {flagged} would be asked about; {} well-known names",
            all.len(),
            known.names.len()
        );
    }
}
