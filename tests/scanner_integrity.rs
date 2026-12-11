//! Scanner root-integrity and incomplete-scan contract, library level.
//! CLI wiring (exit codes, config/baseline access order, refresh) is
//! deliberately not exercised here.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use stellar_upgrade_radar::baseline::Baseline;
use stellar_upgrade_radar::config::Config;
use stellar_upgrade_radar::report::Severity;
use stellar_upgrade_radar::{
    analyze, analyze_with_metadata, classify_root, RootKind, RootSnapshot, ScanOptions,
};

static N: AtomicUsize = AtomicUsize::new(0);

fn project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sur_scanner_{name}_{}_{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}
fn write(dir: &Path, rel: &str, text: &str) {
    let p = dir.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, text).unwrap();
}
fn old_baseline(dir: &Path) -> (PathBuf, Vec<u8>) {
    let bl = dir.join(".upgrade-radar.baseline.json");
    let text = "{\"version\":1,\"findings\":[{\"rule_id\":\"SUR-1002\",\"file\":\"Cargo.toml\",\"line\":1,\"snippet\":\"old-entry\"}]}\n";
    fs::write(&bl, text).unwrap();
    (bl, text.as_bytes().to_vec())
}
fn snapshot_opts(snap: RootSnapshot) -> ScanOptions<'static> {
    ScanOptions {
        root_snapshot: Some(snap),
        ..ScanOptions::default()
    }
}

#[test]
fn root_replaced_before_collection_is_never_scanned_and_refresh_refused() {
    let dir = project("before");
    write(&dir, "a.rs", "fn ok() {}\n");
    let (bl, bytes) = old_baseline(&dir);
    let snap = RootSnapshot::capture(&dir);
    let moved = dir.with_extension("moved");
    let _ = fs::remove_dir_all(&moved);
    fs::rename(&dir, &moved).unwrap();
    fs::create_dir_all(&dir).unwrap();
    write(&dir, "evil.rs", "fn evil() {}\n");
    fs::write(&bl, &bytes).unwrap();

    let (report, meta) = analyze_with_metadata(&dir, Severity::Info, &snapshot_opts(snap));
    assert!(meta.scope_incomplete);
    assert_eq!(report.summary.files_scanned, 0);
    assert!(report.findings.is_empty());
    assert!(!report.errors.is_empty());
    assert!(report.skipped.iter().any(|s| s.file == "."));
    let old = Baseline::load(&bl).unwrap();
    assert!(Baseline::merged_refresh(
        old.as_ref(),
        &report.findings,
        &report.skipped,
        meta.source_files_scanned,
        &meta.protected_files,
        meta.scope_incomplete,
    )
    .is_err());
    assert_eq!(fs::read(&bl).unwrap(), bytes);
    let _ = fs::remove_dir_all(&moved);
}

#[test]
fn root_replaced_after_collection_discards_mixed_results() {
    let dir = project("after");
    write(&dir, "a.rs", "fn ok() {}\n");
    let (_, bytes) = old_baseline(&dir);
    let snap = RootSnapshot::capture(&dir);
    let moved = dir.with_extension("moved");
    let _ = fs::remove_dir_all(&moved);
    let hook = || {
        fs::rename(&dir, &moved).unwrap();
        fs::create_dir_all(&dir).unwrap();
        write(&dir, "evil.rs", "fn evil() {}\n");
    };
    let opts = ScanOptions {
        root_snapshot: Some(snap),
        after_collection_hook: Some(&hook),
        ..ScanOptions::default()
    };
    let (report, meta) = analyze_with_metadata(&dir, Severity::Info, &opts);
    assert!(meta.scope_incomplete);
    assert_eq!(report.summary.files_scanned, 0);
    assert!(report.findings.is_empty());
    assert!(report.errors.iter().any(|e| e.contains("discarded")));
    assert!(report.skipped.iter().any(|s| s.file == "."));
    assert!(report
        .notices
        .iter()
        .any(|n| n.starts_with("ERROR:") && n.contains("discarded")));
    // The refresh gate the CLI applies: snapshot verification and the
    // merged refresh both refuse, the original baseline (moved with the
    // root) is byte-identical, and none is created in the replacement.
    // The binary exposes no mid-scan seam, so CLI exit 2 for this exact
    // timing remains NOT TESTED; residual TOCTOU/swap-back remains.
    assert!(snap.verify_directory_unchanged(&dir).is_err());
    let old = Baseline::load(&moved.join(".upgrade-radar.baseline.json")).unwrap();
    assert!(Baseline::merged_refresh(
        old.as_ref(),
        &report.findings,
        &report.skipped,
        meta.source_files_scanned,
        &meta.protected_files,
        meta.scope_incomplete,
    )
    .is_err());
    assert_eq!(
        fs::read(moved.join(".upgrade-radar.baseline.json")).unwrap(),
        bytes
    );
    assert!(!dir.join(".upgrade-radar.baseline.json").exists());
    let _ = fs::remove_dir_all(&moved);
}

#[test]
fn refused_or_rejected_gitignore_is_incomplete_error_and_refresh_refused() {
    for (name, setup) in [("symlink", 0), ("oversized", 1)] {
        let dir = project(name);
        write(&dir, "a.rs", "fn ok() {}\n");
        let (bl, bytes) = old_baseline(&dir);
        if setup == 0 {
            write(&dir, "real-ignore", "*.rs\n");
            symlink(dir.join("real-ignore"), dir.join(".gitignore")).unwrap();
        } else {
            fs::write(dir.join(".gitignore"), "a".repeat(600)).unwrap();
        }
        let (report, meta) = analyze_with_metadata(&dir, Severity::Info, &ScanOptions::default());
        assert!(meta.scope_incomplete, "{name}");
        assert!(!report.errors.is_empty(), "{name}");
        assert!(
            report.notices.iter().any(|n| n.starts_with("ERROR:")),
            "{name}"
        );
        let old = Baseline::load(&bl).unwrap();
        assert!(Baseline::merged_refresh(
            old.as_ref(),
            &report.findings,
            &report.skipped,
            meta.source_files_scanned,
            &meta.protected_files,
            meta.scope_incomplete,
        )
        .is_err());
        assert_eq!(fs::read(&bl).unwrap(), bytes);
    }
}

#[test]
fn fifo_root_and_fifo_entry_are_never_opened() {
    let dir = project("fifo");
    write(&dir, "a.rs", "fn ok() {}\n");
    assert!(Command::new("mkfifo")
        .arg(dir.join("pipe"))
        .status()
        .unwrap()
        .success());
    let (report, meta) = analyze_with_metadata(&dir, Severity::Info, &ScanOptions::default());
    assert!(!meta.scope_incomplete);
    assert!(report.skipped.iter().any(|s| s.file == "pipe"));

    let (report, meta) =
        analyze_with_metadata(&dir.join("pipe"), Severity::Info, &ScanOptions::default());
    assert_eq!(classify_root(&dir.join("pipe")), RootKind::Special);
    assert!(meta.scope_incomplete);
    assert!(!report.errors.is_empty());
    assert_eq!(report.summary.files_scanned, 0);
}

#[test]
fn dangling_missing_loop_inaccessible_and_deleted_root_not_recreated() {
    let dir = project("kinds");
    symlink(dir.join("nope"), dir.join("dangling")).unwrap();
    assert_eq!(classify_root(&dir.join("dangling")), RootKind::Missing);
    let report = analyze(&dir.join("dangling"), Severity::Info);
    assert!(!report.errors.is_empty());
    assert_eq!(report.summary.files_scanned, 0);

    symlink(dir.join("loop"), dir.join("loop")).unwrap();
    assert_eq!(classify_root(&dir.join("loop")), RootKind::Inaccessible);
    let report = analyze(&dir.join("loop"), Severity::Info);
    assert!(!report.errors.is_empty());

    let gone = project("gone");
    write(&gone, "a.rs", "fn ok() {}\n");
    let snap = RootSnapshot::capture(&gone);
    fs::remove_dir_all(&gone).unwrap();
    let (report, meta) = analyze_with_metadata(&gone, Severity::Info, &snapshot_opts(snap));
    assert!(meta.scope_incomplete);
    assert!(!report.errors.is_empty());
    assert!(!gone.exists(), "scanner must not recreate a deleted root");
}

#[test]
fn generic_text_establishes_no_scope_and_symlinked_config_is_hard_error() {
    let dir = project("scope");
    write(&dir, "README.md", "# hello\n");
    write(&dir, "CHANGELOG.md", "changes\n");
    let (_, meta) = analyze_with_metadata(&dir, Severity::Info, &ScanOptions::default());
    assert_eq!(meta.source_files_scanned, 0);

    write(&dir, "real.toml", "[suppress]\nrules = []\n");
    symlink(dir.join("real.toml"), dir.join(".upgrade-radar.toml")).unwrap();
    // Pre-report failure by design: an Err, not a report notice.
    assert!(Config::load_from_directory(&dir).is_err());
}
