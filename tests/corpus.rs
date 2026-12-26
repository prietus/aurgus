//! Runs `aurgus audit` over the corpus in `tests/corpus` and compares the
//! most severe finding of every case with `tests/corpus/expected.tsv`.
//!
//! The file records what the audit does today, good and bad, so a change to
//! the rules shows up as a diff in it: a miss that becomes a hit, or a clean
//! package that starts raising findings. After changing the rules on
//! purpose, regenerate it with
//!
//!     AURGUS_CORPUS_UPDATE=1 cargo test --test corpus
//!
//! and review the diff. `cargo test --test corpus -- --nocapture` prints the
//! table.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

const GROUPS: [&str; 3] = ["incidents", "shapes", "benign"];

/// "high", "medium", "low" or "none".
fn top_severity(dir: &Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_aurgus"))
        .arg("audit")
        .arg(dir)
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run aurgus");
    let text = String::from_utf8_lossy(&out.stdout);
    let has = |tag: &str| text.lines().any(|l| l.trim_start().starts_with(tag));
    let top = if has("[HIGH]") {
        "high"
    } else if has("[MED ]") {
        "medium"
    } else if has("[LOW ]") {
        "low"
    } else {
        "none"
    };
    // The exit code is what scripts and --noconfirm act on.
    assert_eq!(
        out.status.code(),
        Some(if top == "high" { 2 } else { 0 }),
        "{}: exit code does not match the findings\n{text}",
        dir.display()
    );
    top.to_string()
}

#[test]
fn corpus_matches_expectations() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut actual = BTreeMap::new();
    for group in GROUPS {
        let mut cases: Vec<_> = std::fs::read_dir(root.join(group))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        cases.sort();
        let mut tally: BTreeMap<String, usize> = BTreeMap::new();
        for case in cases {
            let top = top_severity(&root.join(group).join(&case));
            println!("{group:<10} {top:<7} {case}");
            *tally.entry(top.clone()).or_default() += 1;
            actual.insert(format!("{group}/{case}"), top);
        }
        println!("{group:<10} -> {tally:?}\n");
    }

    let file = root.join("expected.tsv");
    let rendered: String = actual.iter().map(|(k, v)| format!("{k}\t{v}\n")).collect();
    if std::env::var_os("AURGUS_CORPUS_UPDATE").is_some() {
        std::fs::write(&file, rendered).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&file).unwrap_or_default();
    let expected: BTreeMap<&str, &str> = expected
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .collect();
    let mut changes = Vec::new();
    for (case, top) in &actual {
        match expected.get(case.as_str()) {
            Some(e) if e == top => {}
            Some(e) => changes.push(format!("{case}: expected {e}, got {top}")),
            None => changes.push(format!("{case}: not in expected.tsv (got {top})")),
        }
    }
    for case in expected.keys() {
        if !actual.contains_key(*case) {
            changes.push(format!("{case}: in expected.tsv but not in the corpus"));
        }
    }
    assert!(
        changes.is_empty(),
        "the audit changed on the corpus (see tests/corpus.rs for how to accept it):\n{}",
        changes.join("\n")
    );
}
