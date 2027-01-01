//! Runs a build showing what matters and keeping the rest in a log.
//!
//! makepkg's own progress lines (`==>`, `->`) stay on screen; the output of
//! compilers and build tools scrolls through a single status line and goes
//! to a log file. When a step fails, the caller decides what to show: often
//! the failure has a known cause (no network while compiling) and a page of
//! stack traces would only make it look as if something were broken.

use crate::util::{self, dim};
use anyhow::{Context, Result};
use std::collections::VecDeque;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// What a failed step said that shows it wanted the network.
const NETWORK_ERRORS: &[&str] = &[
    "enetunreach",
    "network is unreachable",
    "could not resolve host",
    "couldn't resolve host",
    "temporary failure in name resolution",
    "name or service not known",
    "eai_again",
    "enotfound",
    "failed to lookup address",
    "no such host",
    "dial tcp",
    "failed to resolve address",
    "unable to access 'http",
    "could not connect to server",
    "failed to connect to",
];
const TAIL: usize = 200;
/// With the network off, a step still reporting network errors this long
/// after its first one is retrying, and will go on for minutes before it
/// fails the same way: it is stopped.
const RETRYING: Duration = if cfg!(test) {
    Duration::from_millis(300)
} else {
    Duration::from_secs(10)
};

pub struct Outcome {
    pub ok: bool,
    /// The first line that shows the step tried to use the network.
    pub network_error: Option<String>,
    tail: VecDeque<String>,
}

impl Outcome {
    /// The last lines of output, for when the cause is not known.
    pub fn print_tail(&self, lines: usize) {
        let skip = self.tail.len().saturating_sub(lines);
        for l in self.tail.iter().skip(skip) {
            println!("    {}", dim(format!("│ {l}")));
        }
    }
}

/// How build output is presented.
pub struct Log {
    path: PathBuf,
    /// Show everything as it comes instead of the single status line.
    verbose: bool,
    /// makepkg announces the package at every step; once is enough.
    announced: std::cell::Cell<bool>,
}

/// Removes escape sequences and other control characters.
fn plain(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
        } else if c == '\t' {
            out.push(' ');
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

fn network_error(line: &str) -> bool {
    let l = line.to_lowercase();
    NETWORK_ERRORS.iter().any(|p| l.contains(p))
}

/// makepkg's own messages that are worth keeping on screen. Its error
/// lines are left to the caller, who knows whether the failure matters.
fn is_progress(line: &str) -> bool {
    (line.starts_with("==> ") || line.starts_with("  -> "))
        && !line.starts_with("==> ERROR")
        && !line.starts_with("==> Checking runtime dependencies")
        && !line.starts_with("==> Checking buildtime dependencies")
        // Always printed by the second step, which builds what the first
        // one extracted.
        && !line.starts_with("==> WARNING: Using existing $srcdir")
}

fn columns() -> usize {
    // SAFETY: TIOCGWINSZ only writes into the winsize passed to it.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(1, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_col > 20 {
            return ws.ws_col as usize;
        }
    }
    80
}

impl Log {
    /// Starts an empty log for `base`.
    pub fn new(base: &str, verbose: bool) -> Result<Self> {
        let dir = util::cache_dir().join("log");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{base}.log"));
        std::fs::write(&path, "")?;
        Ok(Log {
            path,
            verbose: verbose || !std::io::stdout().is_terminal(),
            announced: Default::default(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Runs `cmd` to the end, appending its output to the log. `offline`
    /// says it runs without network: if it keeps retrying, it is stopped.
    pub fn run(&self, mut cmd: Command, offline: bool) -> Result<Outcome> {
        let mut log = std::fs::OpenOptions::new().append(true).open(&self.path)?;
        let (mut reader, writer) = std::io::pipe()?;
        cmd.stdout(writer.try_clone()?).stderr(writer);
        let mut child = cmd.spawn().context("failed to run makepkg")?;
        // The command holds the write ends; they must go for the read to end.
        drop(cmd);

        let mut out = Outcome {
            ok: false,
            network_error: None,
            tail: VecDeque::with_capacity(TAIL),
        };
        let width = columns();
        let stdout = std::io::stdout();
        let mut status_shown = false;
        let mut pending: Vec<u8> = Vec::new();
        let mut buf = [0u8; 8192];
        let mut first_network_error: Option<Instant> = None;
        let retrying = std::cell::Cell::new(false);
        let mut line_done = |raw: &[u8], whole: bool| {
            let line = plain(&String::from_utf8_lossy(raw));
            if line.trim().is_empty() {
                return;
            }
            if whole {
                if network_error(&line) {
                    if out.network_error.is_none() {
                        out.network_error = Some(line.trim().to_string());
                    }
                    let first = *first_network_error.get_or_insert_with(Instant::now);
                    if offline && first.elapsed() >= RETRYING {
                        retrying.set(true);
                    }
                }
                if out.tail.len() == TAIL {
                    out.tail.pop_front();
                }
                out.tail.push_back(line.clone());
            }
            if self.verbose {
                return;
            }
            let mut so = stdout.lock();
            if status_shown {
                let _ = write!(so, "\r\x1b[2K");
                status_shown = false;
            }
            if whole && is_progress(&line) {
                if line.starts_with("==> Making package") && self.announced.replace(true) {
                    return;
                }
                let _ = writeln!(so, "{line}");
            } else {
                let shown: String = line.trim().chars().take(width.saturating_sub(8)).collect();
                let _ = write!(so, "    {}", dim(format!("│ {shown}")));
                status_shown = true;
            }
            let _ = so.flush();
        };
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let _ = log.write_all(&buf[..n]);
            if self.verbose {
                let mut so = stdout.lock();
                let _ = so.write_all(&buf[..n]);
                let _ = so.flush();
            }
            for &b in &buf[..n] {
                // A carriage return ends a progress-bar frame: show it, but
                // it is not a line of output to keep.
                if b == b'\n' || b == b'\r' {
                    line_done(&pending, b == b'\n');
                    pending.clear();
                } else {
                    pending.push(b);
                }
            }
            if retrying.get() {
                // Takes everything in the sandbox with it.
                let _ = child.kill();
                let _ = writeln!(
                    log,
                    "\naurgus: stopped this step: it kept retrying the network, which is off"
                );
                pending.clear();
                break;
            }
        }
        line_done(&pending, true);
        if status_shown {
            print!("\r\x1b[2K");
            let _ = std::io::stdout().flush();
        }
        out.ok = child.wait().context("failed to run makepkg")?.success();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_output() {
        assert_eq!(
            plain("\x1b[1m\x1b[32m==>\x1b[m\x0f Starting\tbuild()..."),
            "==> Starting build()..."
        );
        assert!(is_progress("==> Starting build()..."));
        assert!(is_progress("  -> Creating working copy"));
        assert!(!is_progress("Compiling foo"));
        assert!(!is_progress("==> ERROR: A failure occurred in check()."));
        for l in [
            "npm error code ENETUNREACH",
            "curl: (6) Could not resolve host: example.invalid",
            "go: github.com/x/y@v1: Get \"https://proxy.golang.org/\": dial tcp: lookup proxy.golang.org: Temporary failure in name resolution",
            "fatal: unable to access 'https://example.invalid/x.git/': Could not resolve host",
            "error: failed to lookup address information: Temporary failure in name resolution",
            "curl: (7) Failed to connect to example.invalid:443 after 1 ms: Could not connect to server",
        ] {
            assert!(network_error(l), "{l}");
        }
        assert!(!network_error("error[E0382]: borrow of moved value"));
        assert!(!network_error(
            "FileExistsError: File already exists: test-env"
        ));
    }

    #[test]
    fn keeps_a_log_and_finds_the_cause() {
        let dir = std::env::temp_dir().join(format!("aurgus-buildlog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = Log {
            path: dir.join("x.log"),
            verbose: true,
            announced: Default::default(),
        };
        std::fs::write(&log.path, "").unwrap();
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            "echo one; echo 'npm error code ENETUNREACH' >&2; echo three; exit 3",
        ]);
        let out = log.run(cmd, true).unwrap();
        let text = std::fs::read_to_string(&log.path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!out.ok);
        assert_eq!(
            out.network_error.as_deref(),
            Some("npm error code ENETUNREACH")
        );
        assert_eq!(out.tail, ["one", "npm error code ENETUNREACH", "three"]);
        assert_eq!(text.lines().count(), 3);
    }

    /// A step that keeps retrying the network is stopped when the network
    /// is off, and left alone otherwise.
    #[test]
    fn stops_a_retry_loop() {
        let dir = std::env::temp_dir().join(format!("aurgus-retry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = Log {
            path: dir.join("x.log"),
            verbose: true,
            announced: Default::default(),
        };
        std::fs::write(&log.path, "").unwrap();
        let run = |offline: bool| {
            let mut cmd = Command::new("sh");
            cmd.args([
                "-c",
                "for i in 1 2 3 4 5 6 7 8 9 10; do \
                 echo 'warning: spurious network error: Could not resolve host: x.invalid'; \
                 sleep 0.2; done; echo done",
            ]);
            log.run(cmd, offline).unwrap()
        };
        let stopped = run(true);
        let finished = run(false);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!stopped.ok && stopped.network_error.is_some());
        assert!(stopped.tail.len() < 10, "{:?}", stopped.tail);
        assert!(finished.ok);
        assert_eq!(finished.tail.back().map(String::as_str), Some("done"));
    }
}
