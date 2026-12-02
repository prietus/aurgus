//! Transaction history read from pacman's log, and rollback to the state
//! right after a transaction using package files that are still on disk.

use crate::archive::{self, Archive, Remote};
use crate::pacman;
use crate::util::{self, bold, dim, green, msg, red, yellow};
use crate::vercmp::vercmp;
use anyhow::{Context, Result, bail};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: aurgus history [list] [N|all]   last N transactions (default 20)
       aurgus history info <id|last>    what a transaction changed
       aurgus history rollback <id>     return to the state right after transaction <id>
       aurgus history undo              revert the last transaction";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Installed,
    Upgraded,
    Downgraded,
    Reinstalled,
    Removed,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Installed => "installed",
            Kind::Upgraded => "upgraded",
            Kind::Downgraded => "downgraded",
            Kind::Reinstalled => "reinstalled",
            Kind::Removed => "removed",
        }
    }
}

#[derive(Debug, PartialEq)]
struct Event {
    kind: Kind,
    name: String,
    /// Version before the transaction; `None` if it was not installed.
    old: Option<String>,
    /// Version after the transaction; `None` if it was removed.
    new: Option<String>,
}

#[derive(Debug)]
struct Tx {
    /// 1-based position among the transactions that changed a package.
    id: usize,
    when: String,
    /// The `pacman ...` invocation logged before the transaction.
    command: String,
    events: Vec<Event>,
    /// False when the log has no "transaction completed" for it.
    completed: bool,
}

/// "upgraded foo (1.0-1 -> 1.1-1)" / "installed foo (1.0-1)" / ...
fn parse_event(s: &str) -> Option<Event> {
    let (verb, rest) = s.split_once(' ')?;
    let kind = match verb {
        "installed" => Kind::Installed,
        "upgraded" => Kind::Upgraded,
        "downgraded" => Kind::Downgraded,
        "reinstalled" => Kind::Reinstalled,
        "removed" => Kind::Removed,
        _ => return None,
    };
    let (name, versions) = rest.split_once(" (")?;
    let versions = versions.strip_suffix(')')?;
    let (old, new) = match kind {
        Kind::Installed => (None, Some(versions.to_string())),
        Kind::Removed => (Some(versions.to_string()), None),
        Kind::Reinstalled => (Some(versions.to_string()), Some(versions.to_string())),
        Kind::Upgraded | Kind::Downgraded => {
            let (o, n) = versions.split_once(" -> ")?;
            (Some(o.to_string()), Some(n.to_string()))
        }
    };
    Some(Event {
        kind,
        name: name.to_string(),
        old,
        new,
    })
}

/// Transactions that changed at least one package, oldest first.
fn parse_log(text: &str) -> Vec<Tx> {
    fn close(txs: &mut Vec<Tx>, open: &mut Option<Tx>, completed: bool) {
        if let Some(mut t) = open.take()
            && !t.events.is_empty()
        {
            t.completed = completed;
            t.id = txs.len() + 1;
            txs.push(t);
        }
    }
    let mut txs = Vec::new();
    let mut open: Option<Tx> = None;
    let mut command = String::new();
    for line in text.lines() {
        let Some((when, rest)) = line.strip_prefix('[').and_then(|l| l.split_once("] ")) else {
            continue;
        };
        if let Some(c) = rest.strip_prefix("[PACMAN] Running '") {
            command = c.strip_suffix('\'').unwrap_or(c).to_string();
            continue;
        }
        let Some(alpm) = rest.strip_prefix("[ALPM] ") else {
            continue;
        };
        match alpm {
            "transaction started" => {
                // A previous one without an end was interrupted; what it
                // logged did happen.
                close(&mut txs, &mut open, false);
                open = Some(Tx {
                    id: 0,
                    when: when.to_string(),
                    command: command.clone(),
                    events: Vec::new(),
                    completed: false,
                });
            }
            "transaction completed" => close(&mut txs, &mut open, true),
            "transaction failed" | "transaction interrupted" => close(&mut txs, &mut open, false),
            _ => {
                if let Some(t) = open.as_mut()
                    && let Some(e) = parse_event(alpm)
                {
                    t.events.push(e);
                }
            }
        }
    }
    close(&mut txs, &mut open, false);
    txs
}

/// Version (`None` = not installed) that every package touched after
/// transaction `id` had right after it.
fn state_after(txs: &[Tx], id: usize) -> BTreeMap<String, Option<String>> {
    let mut state = BTreeMap::new();
    // Newest to oldest, so the oldest change of each package wins.
    for t in txs.iter().rev().take_while(|t| t.id > id) {
        for e in t.events.iter().rev() {
            state.insert(e.name.clone(), e.old.clone());
        }
    }
    state
}

#[derive(Debug, Default, PartialEq)]
struct Plan {
    /// (name, currently installed version, version to go back to)
    install: Vec<(String, Option<String>, String)>,
    /// (name, installed version)
    remove: Vec<(String, String)>,
}

impl Plan {
    fn is_empty(&self) -> bool {
        self.install.is_empty() && self.remove.is_empty()
    }
}

/// Compares the wanted state with what is really installed now, so changes
/// made outside the log's view (or already reverted) are handled correctly.
fn make_plan(
    target: &BTreeMap<String, Option<String>>,
    installed: &HashMap<String, String>,
) -> Plan {
    let mut plan = Plan::default();
    for (name, want) in target {
        match (want, installed.get(name)) {
            (Some(w), Some(cur)) if w == cur => {}
            (Some(w), cur) => plan.install.push((name.clone(), cur.cloned(), w.clone())),
            (None, Some(cur)) => plan.remove.push((name.clone(), cur.clone())),
            (None, None) => {}
        }
    }
    plan
}

/// "foo-1:2.0-1-x86_64.pkg.tar.zst" -> "foo-1:2.0-1". Signatures and partial
/// downloads are not package files.
fn file_key(file: &str) -> Option<&str> {
    let at = file.find(".pkg.tar")?;
    let ext = &file[at + ".pkg.tar".len()..];
    if ext.matches('.').count() > 1 {
        return None;
    }
    file[..at].rsplit_once('-').map(|(key, _arch)| key)
}

fn index_dir(dir: &Path, index: &mut HashMap<String, PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        if let Some(key) = e.file_name().to_str().and_then(file_key) {
            index.entry(key.to_string()).or_insert_with(|| e.path());
        }
    }
}

/// "name-version" -> package file, from pacman's cache directories first,
/// then from the build directories of aurgus and of other AUR helpers (where
/// AUR packages end up) and from earlier archive downloads.
fn package_files() -> HashMap<String, PathBuf> {
    let mut index = HashMap::new();
    let mut dirs = pacman::conf("CacheDir", None);
    if dirs.is_empty() {
        dirs.push("/var/cache/pacman/pkg/".into());
    }
    for d in &dirs {
        index_dir(Path::new(d), &mut index);
    }
    // One subdirectory per package base in each of these.
    let mut builds = vec![util::clone_dir("")];
    if let Some(cache) = util::cache_dir().parent() {
        builds.push(cache.join("yay"));
        builds.push(cache.join("paru").join("clone"));
    }
    for b in builds {
        if let Ok(rd) = std::fs::read_dir(b) {
            for e in rd.flatten() {
                index_dir(&e.path(), &mut index);
            }
        }
    }
    index_dir(&kept_dir(), &mut index);
    index_dir(&archive::dir(), &mut index);
    index
}

/// Where `-Sc` keeps built packages when it removes the build directories.
pub fn kept_dir() -> PathBuf {
    util::cache_dir().join("pkg")
}

/// "foo-bar-1:2.0-1" -> ("foo-bar", "1:2.0-1")
fn split_key(key: &str) -> Option<(&str, &str)> {
    let rel = key.rfind('-')?;
    let ver = key[..rel].rfind('-')?;
    Some((&key[..ver], &key[ver + 1..]))
}

/// Of the versions of one package, newest build first, the ones a rollback
/// may need: the installed one and the newest other. None if the package is
/// not installed.
fn worth_keeping<'a>(versions: &[&'a str], current: Option<&str>) -> Vec<&'a str> {
    let Some(current) = current else {
        return Vec::new();
    };
    let installed = versions.iter().find(|v| **v == current);
    let previous = versions.iter().find(|v| **v != current);
    installed.into_iter().chain(previous).copied().collect()
}

/// Called before the build directories are removed: of every installed
/// package built there, moves the installed version and the one built
/// before it to `kept_dir`, so they can still be rolled back to. Anything
/// older in `kept_dir` is deleted. Returns how many files are kept.
pub fn keep_built_packages() -> Result<usize> {
    let kept = kept_dir();
    let mut found: HashMap<String, PathBuf> = HashMap::new();
    index_dir(&kept, &mut found);
    if let Ok(rd) = std::fs::read_dir(util::clone_dir("")) {
        for e in rd.flatten() {
            index_dir(&e.path(), &mut found);
        }
    }
    let installed = pacman::installed()?;
    let mtime = |p: &Path| p.metadata().and_then(|m| m.modified()).ok();
    let mut by_name: HashMap<&str, Vec<(&str, &PathBuf)>> = HashMap::new();
    for (key, path) in &found {
        if let Some((name, version)) = split_key(key) {
            by_name.entry(name).or_default().push((version, path));
        }
    }
    let mut count = 0;
    for (name, mut files) in by_name {
        // Newest build first; the installed one always survives.
        files.sort_by_key(|(_, p)| std::cmp::Reverse(mtime(p)));
        let versions: Vec<&str> = files.iter().map(|(v, _)| *v).collect();
        let wanted = worth_keeping(&versions, installed.get(name).map(String::as_str));
        for (version, path) in files {
            let keep = wanted.contains(&version);
            let in_kept = path.parent() == Some(kept.as_path());
            if !keep {
                if in_kept {
                    std::fs::remove_file(path)?;
                }
                continue;
            }
            count += 1;
            if !in_kept {
                std::fs::create_dir_all(&kept)?;
                let dest = kept.join(path.file_name().unwrap_or_default());
                // rename fails across filesystems (a configured builddir).
                if std::fs::rename(path, &dest).is_err() {
                    std::fs::copy(path, &dest)
                        .with_context(|| format!("keeping {}", path.display()))?;
                }
            }
        }
    }
    Ok(count)
}

fn load() -> Result<Vec<Tx>> {
    let path = pacman::conf("LogFile", None)
        .into_iter()
        .next()
        .unwrap_or_else(|| "/var/log/pacman.log".into());
    let data = std::fs::read(&path).with_context(|| format!("reading {path}"))?;
    // Scriptlet output in the log is not guaranteed to be UTF-8.
    Ok(parse_log(&String::from_utf8_lossy(&data)))
}

/// "2026-12-02T21:44:24+0100" -> "2026-12-02 21:44"
fn short_when(when: &str) -> String {
    when.chars().take(16).collect::<String>().replace('T', " ")
}

fn summary(t: &Tx) -> String {
    [
        Kind::Installed,
        Kind::Upgraded,
        Kind::Downgraded,
        Kind::Reinstalled,
        Kind::Removed,
    ]
    .iter()
    .filter_map(|&k| {
        let n = t.events.iter().filter(|e| e.kind == k).count();
        (n > 0).then(|| format!("{n} {}", k.label()))
    })
    .collect::<Vec<_>>()
    .join(", ")
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max - 1).chain(['…']).collect()
    }
}

fn parse_id(s: &str, txs: &[Tx]) -> Result<usize> {
    if s == "last" {
        return Ok(txs.len());
    }
    match s.parse::<usize>() {
        Ok(id) if (1..=txs.len()).contains(&id) => Ok(id),
        Ok(id) => bail!(
            "there is no transaction {id} (the log has 1 to {})",
            txs.len()
        ),
        Err(_) => bail!("'{s}' is not a transaction id\n{USAGE}"),
    }
}

pub fn run(targets: &[String]) -> Result<i32> {
    let t: Vec<&str> = targets.iter().map(String::as_str).collect();
    if matches!(t.as_slice(), ["help"]) {
        println!("{USAGE}");
        return Ok(0);
    }
    let txs = load()?;
    if txs.is_empty() {
        bail!("pacman's log has no transactions");
    }
    match t.as_slice() {
        [] | ["list"] => list(&txs, 20),
        [n] | ["list", n] if *n == "all" || n.parse::<usize>().is_ok() => {
            list(&txs, n.parse().unwrap_or(usize::MAX))
        }
        ["info", id] => info(&txs[parse_id(id, &txs)? - 1]),
        ["rollback", id] => rollback(&txs, parse_id(id, &txs)?),
        ["undo"] => {
            if txs.len() < 2 {
                bail!("the log does not go back before the last transaction");
            }
            rollback(&txs, txs.len() - 1)
        }
        _ => bail!("{USAGE}"),
    }
}

fn list(txs: &[Tx], count: usize) -> Result<i32> {
    println!(
        "{}",
        bold(format!(
            "{:>5}  {:<16}  {:<34}  {}",
            "ID", "Date", "Changes", "Command"
        ))
    );
    for t in &txs[txs.len().saturating_sub(count)..] {
        let mut changes = truncate(&summary(t), 34);
        changes = format!("{changes:<34}");
        if !t.completed {
            changes = yellow(changes);
        }
        println!(
            "{:>5}  {:<16}  {changes}  {}{}",
            t.id,
            short_when(&t.when),
            dim(truncate(&t.command, 60)),
            if t.completed { "" } else { " (interrupted)" },
        );
    }
    Ok(0)
}

fn info(t: &Tx) -> Result<i32> {
    let row = |k: &str, v: &str| println!("{} {v}", bold(format!("{k:<12}")));
    row("Transaction:", &t.id.to_string());
    row("Date:", &t.when);
    row("Command:", &t.command);
    row(
        "Status:",
        if t.completed {
            "completed"
        } else {
            "interrupted"
        },
    );
    row("Changes:", &summary(t));
    let width = t.events.iter().map(|e| e.name.len()).max().unwrap_or(0);
    for e in &t.events {
        let versions = match (&e.old, &e.new) {
            (Some(o), Some(n)) if o != n => format!("{o} -> {n}"),
            (Some(v), _) | (_, Some(v)) => v.clone(),
            (None, None) => String::new(),
        };
        let label = format!("{:<11}", e.kind.label());
        let label = match e.kind {
            Kind::Installed => green(label),
            Kind::Removed => red(label),
            Kind::Downgraded => yellow(label),
            _ => label,
        };
        println!("  {label} {:<width$}  {versions}", e.name);
    }
    Ok(0)
}

fn rollback(txs: &[Tx], id: usize) -> Result<i32> {
    let plan = make_plan(&state_after(txs, id), &pacman::installed()?);
    if plan.is_empty() {
        println!("Nothing to do: the system already matches transaction {id}.");
        return Ok(0);
    }

    // Resolve every file before touching anything: on disk, else in the
    // package archive.
    let files = package_files();
    let archive = Archive::new();
    let mut paths = Vec::new();
    let mut remote: HashMap<&str, Remote> = HashMap::new();
    let mut missing = Vec::new();
    let mut announced = false;
    for (name, _, want) in &plan.install {
        if let Some(p) = files.get(&format!("{name}-{want}")) {
            paths.push(p.to_string_lossy().into_owned());
            continue;
        }
        if let Some(a) = &archive {
            if !announced {
                msg(&format!("Looking for missing packages in {}", a.base()));
                announced = true;
            }
            if let Some(r) = a.find(name, want)? {
                remote.insert(name, r);
                continue;
            }
        }
        missing.push((name.as_str(), want.as_str()));
    }
    // Packages from outside the repositories (AUR, local builds) exist
    // nowhere else, so the rollback can go on without them if the user
    // agrees. A repository package that cannot be found is never skipped.
    let sync = if missing.is_empty() {
        Default::default()
    } else {
        pacman::sync_names()?
    };
    let skipped: Vec<&str> = if missing.iter().any(|(n, _)| sync.contains(*n)) {
        Vec::new()
    } else {
        missing.iter().map(|(n, _)| *n).collect()
    };
    if plan.remove.is_empty() && skipped.len() == plan.install.len() {
        util::error("the old versions are no longer on disk and cannot be downloaded:");
        for (n, v) in &missing {
            eprintln!("  {n}-{v}");
        }
        bail!("cannot roll back to transaction {id}; nothing was changed");
    }
    if !missing.is_empty() && skipped.is_empty() {
        util::error(&format!(
            "{} of the {} package files needed are not {}:",
            missing.len(),
            plan.install.len(),
            match &archive {
                Some(_) => "on disk nor in the archive",
                None => "on disk, and no package archive is configured",
            }
        ));
        for (n, v) in &missing {
            eprintln!("  {n}-{v}");
        }
        bail!("cannot roll back to transaction {id}; nothing was changed");
    }

    let target = &txs[id - 1];
    msg(&format!(
        "Rollback to transaction {id} ({}), reverting {} later transaction(s)",
        short_when(&target.when),
        txs.len() - id
    ));
    let width = plan
        .install
        .iter()
        .map(|(n, ..)| n.len())
        .chain(plan.remove.iter().map(|(n, _)| n.len()))
        .max()
        .unwrap_or(0);
    let mut readded = false;
    for (name, cur, want) in &plan.install {
        if skipped.contains(&name.as_str()) {
            println!(
                "  {} {name:<width$}  {}  {}",
                yellow("keep     "),
                cur.as_deref().unwrap_or("not installed"),
                dim(format!("(no package file for {want})"))
            );
            continue;
        }
        let (label, versions) = match cur {
            None => {
                readded = true;
                (green("install  "), want.clone())
            }
            Some(c) if vercmp(want, c) == Ordering::Less => {
                (yellow("downgrade"), format!("{c} -> {want}"))
            }
            Some(c) => ("upgrade  ".to_string(), format!("{c} -> {want}")),
        };
        let from = if remote.contains_key(name.as_str()) {
            dim("  (from the archive)")
        } else {
            String::new()
        };
        println!("  {label} {name:<width$}  {versions}{from}");
    }
    for (name, cur) in &plan.remove {
        println!("  {} {name:<width$}  {cur}", red("remove   "));
    }
    println!(
        "{}",
        dim(
            "Only package versions are reverted: configuration files, data migrated by\n\
             install scripts and anything else outside the packages stay as they are."
        )
    );
    if readded {
        println!(
            "{}",
            dim(
                "The log does not record why a package was installed: the ones installed\n\
                 again become explicit (change it with pacman -D --asdeps)."
            )
        );
    }
    let question = if skipped.is_empty() {
        "Proceed with the rollback?"
    } else {
        util::warn(&format!(
            "{} package(s) from outside the repositories stay as they are: their old \
             package files are gone. They were built against newer versions of what is \
             being downgraded and may stop working.",
            skipped.len()
        ));
        "Proceed with the rollback without them?"
    };
    // Default "no", so an unattended run never rolls back.
    if !util::ask(question, false)? {
        return Ok(1);
    }

    if let Some(a) = &archive {
        let mut remote: Vec<&Remote> = remote.values().collect();
        remote.sort_by(|x, y| x.file.cmp(&y.file));
        for (i, r) in remote.iter().enumerate() {
            println!(
                "{}",
                dim(format!(
                    "({}/{}) downloading {}",
                    i + 1,
                    remote.len(),
                    r.file
                ))
            );
            let path = a
                .fetch(r)
                .context("the rollback was not started; nothing was changed")?;
            paths.push(path.to_string_lossy().into_owned());
        }
    }

    // Old versions first: the current ones may depend on packages that are
    // about to be removed.
    if !paths.is_empty() {
        let mut args: Vec<String> = ["-U", "--noconfirm", "--"].map(String::from).into();
        args.extend(paths);
        if pacman::run(&args, true)? != 0 {
            bail!("pacman could not install the old packages; nothing was changed");
        }
    }
    if !plan.remove.is_empty() {
        let mut args: Vec<String> = ["-R", "--noconfirm", "--"].map(String::from).into();
        args.extend(plan.remove.iter().map(|(n, _)| n.clone()));
        if pacman::run(&args, true)? != 0 {
            bail!(
                "the old versions were installed, but pacman could not remove: {}",
                plan.remove
                    .iter()
                    .map(|(n, _)| n.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            );
        }
    }
    let held: Vec<&str> = plan
        .install
        .iter()
        .filter(|(name, cur, want)| {
            !skipped.contains(&name.as_str())
                && cur
                    .as_ref()
                    .is_some_and(|c| vercmp(want, c) == Ordering::Less)
        })
        .map(|(n, ..)| n.as_str())
        .collect();
    if !held.is_empty() {
        println!(
            "The next -Syu will upgrade these again; to hold them use --ignore or IgnorePkg:\n  {}",
            held.join(" ")
        );
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\
[2026-01-01T10:00:00+0000] [PACMAN] Running 'pacman -S foo bar'
[2026-01-01T10:00:01+0000] [ALPM] transaction started
[2026-01-01T10:00:01+0000] [ALPM] installed foo (1.0-1)
[2026-01-01T10:00:01+0000] [ALPM] installed bar (1:2.0-1)
[2026-01-01T10:00:02+0000] [ALPM-SCRIPTLET] upgraded nothing (really)
[2026-01-01T10:00:02+0000] [ALPM] transaction completed
[2026-01-01T10:00:02+0000] [ALPM] running '30-systemd-update.hook'...
[2026-01-02T10:00:00+0000] [PACMAN] Running 'pacman -Syu'
[2026-01-02T10:00:01+0000] [ALPM] transaction started
[2026-01-02T10:00:02+0000] [ALPM] transaction completed
[2026-01-02 11:00] [ALPM] transaction started
[2026-01-02 11:00] [ALPM] upgraded foo (1.0-1 -> 1.1-1)
[2026-01-02 11:00] [ALPM] installed baz (3-1)
[2026-01-02 11:00] [ALPM] transaction completed
[2026-01-03T10:00:00+0000] [PACMAN] Running 'pacman -R bar'
[2026-01-03T10:00:01+0000] [ALPM] transaction started
[2026-01-03T10:00:01+0000] [ALPM] removed bar (1:2.0-1)
[2026-01-03T10:00:01+0000] [ALPM] upgraded foo (1.1-1 -> 1.2-1)
";

    fn s(v: &str) -> Option<String> {
        Some(v.to_string())
    }

    #[test]
    fn parses_transactions() {
        let txs = parse_log(LOG);
        // The empty transaction gets no id.
        assert_eq!(txs.iter().map(|t| t.id).collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(txs[0].command, "pacman -S foo bar");
        assert_eq!(txs[0].events.len(), 2);
        assert_eq!(txs[0].events[1].new, s("1:2.0-1"));
        assert_eq!(txs[1].command, "pacman -Syu");
        assert_eq!(short_when(&txs[1].when), "2026-01-02 11:00");
        assert_eq!(summary(&txs[1]), "1 installed, 1 upgraded");
        assert!(txs[1].completed && !txs[2].completed);
        assert_eq!(
            txs[2].events[0],
            Event {
                kind: Kind::Removed,
                name: "bar".into(),
                old: s("1:2.0-1"),
                new: None
            }
        );
    }

    #[test]
    fn plans_rollback() {
        let txs = parse_log(LOG);
        let state = state_after(&txs, 1);
        assert_eq!(state["foo"], s("1.0-1"));
        assert_eq!(state["bar"], s("1:2.0-1"));
        assert_eq!(state["baz"], None);

        let installed: HashMap<String, String> = [("foo", "1.2-1"), ("baz", "3-1")]
            .into_iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        let plan = make_plan(&state, &installed);
        assert_eq!(
            plan.install,
            [
                ("bar".to_string(), None, "1:2.0-1".to_string()),
                ("foo".to_string(), s("1.2-1"), "1.0-1".to_string())
            ]
        );
        assert_eq!(plan.remove, [("baz".to_string(), "3-1".to_string())]);

        // Already there: nothing to do.
        assert!(make_plan(&state_after(&txs, 3), &installed).is_empty());
        let reverted: HashMap<String, String> = [("foo", "1.0-1"), ("bar", "1:2.0-1")]
            .into_iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        assert!(make_plan(&state, &reverted).is_empty());
    }

    #[test]
    fn package_file_names() {
        assert_eq!(split_key("foo-bar-1:2.0-1"), Some(("foo-bar", "1:2.0-1")));
        assert_eq!(split_key("foo"), None);
        let built = ["3-1", "2-1", "1-1"];
        assert_eq!(worth_keeping(&built, Some("2-1")), ["2-1", "3-1"]);
        assert_eq!(worth_keeping(&built, Some("3-1")), ["3-1", "2-1"]);
        assert_eq!(worth_keeping(&built, Some("9-1")), ["3-1"]);
        assert!(worth_keeping(&built, None).is_empty());
        assert_eq!(
            file_key("foo-bar-1:2.0-1-x86_64.pkg.tar.zst"),
            Some("foo-bar-1:2.0-1")
        );
        assert_eq!(file_key("foo-1.0-1-any.pkg.tar"), Some("foo-1.0-1"));
        assert_eq!(file_key("foo-1.0-1-any.pkg.tar.xz.sig"), None);
        assert_eq!(file_key("foo-1.0-1-any.pkg.tar.zst.part"), None);
        assert_eq!(file_key("PKGBUILD"), None);
    }
}
