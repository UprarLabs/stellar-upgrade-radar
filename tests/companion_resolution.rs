//! SUR-1002 companion-resolution contract, library level. CLI wiring
//! (exit codes and calling `merged_refresh`) is deliberately not here;
//! baseline protection is proven through the actual scan metadata.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use stellar_upgrade_radar::baseline::Baseline;
use stellar_upgrade_radar::report::{Report, Severity};
use stellar_upgrade_radar::scan::CompanionStatus;
use stellar_upgrade_radar::{analyze_with_metadata, ScanMetadata, ScanOptions};

static N: AtomicUsize = AtomicUsize::new(0);
const JS: &str = "{\"dependencies\":{\"@stellar/stellar-sdk\":\"^17.3.0\"}}\n";

fn project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sur_companion_{name}_{}_{}",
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
fn scan(dir: &Path) -> (Report, ScanMetadata) {
    analyze_with_metadata(dir, Severity::Info, &ScanOptions::default())
}
fn sur(r: &Report) -> Vec<&stellar_upgrade_radar::report::Finding> {
    r.findings
        .iter()
        .filter(|f| f.rule_id == "SUR-1002")
        .collect()
}
fn lock_v3(ver: &str) -> String {
    format!("{{\"lockfileVersion\":3,\"packages\":{{\"\":{{}},\"node_modules/@stellar/stellar-sdk\":{{\"version\":\"{ver}\"}}}}}}\n")
}

#[test]
fn absent_valid_and_precedence_are_distinct() {
    let dir = project("absent");
    write(&dir, "package.json", JS);
    let (r, m) = scan(&dir);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(sur(&r).is_empty());
    assert!(m
        .companion_outcomes
        .iter()
        .any(|o| o.status == CompanionStatus::Absent));

    // Valid authoritative lock wins over a stale yarn.lock.
    write(&dir, "package-lock.json", &lock_v3("17.3.0"));
    write(
        &dir,
        "yarn.lock",
        "\"@stellar/stellar-sdk@^17.3.0\":\n  version \"16.0.0\"\n",
    );
    let (r, _) = scan(&dir);
    assert!(
        r.errors.is_empty() && sur(&r).is_empty(),
        "{:?} {:?}",
        r.errors,
        sur(&r)
    );

    // The same valid lock resolving old is a real finding.
    write(&dir, "package-lock.json", &lock_v3("16.0.0"));
    let (r, _) = scan(&dir);
    assert_eq!(sur(&r).len(), 1);
}

#[test]
fn package_lock_v1_resolves_and_wrong_typed_entries_error() {
    let dir = project("v1");
    write(&dir, "package.json", JS);
    write(&dir, "package-lock.json",
        "{\"lockfileVersion\":1,\"dependencies\":{\"@stellar/stellar-sdk\":{\"version\":\"16.0.0\"}}}\n");
    let (r, _) = scan(&dir);
    assert_eq!(
        sur(&r).len(),
        1,
        "v1 old resolution must not be silent-clean: {:?}",
        r.findings
    );

    write(&dir, "package-lock.json",
        "{\"lockfileVersion\":3,\"packages\":{\"node_modules/@stellar/stellar-sdk\":{\"version\":123}}}\n");
    let (r, m) = scan(&dir);
    assert!(!r.errors.is_empty(), "wrong-typed version");
    assert!(m.protected_files.contains("package.json"));

    for bad in ["{}\n", "[]\n", "{not json\n", "{\"packages\":{}}\n"] {
        write(&dir, "package-lock.json", bad);
        let (r, m) = scan(&dir);
        assert!(!r.errors.is_empty(), "{bad}");
        assert!(m.protected_files.contains("package.json"), "{bad}");
    }
}

#[test]
fn malformed_or_refused_authoritative_never_falls_back_and_preserves_baseline() {
    let dir = project("fallback");
    write(&dir, "package.json", JS);
    write(&dir, "package-lock.json", "{malformed\n");
    // A stale yarn resolution would produce a finding if it were used.
    write(
        &dir,
        "yarn.lock",
        "\"@stellar/stellar-sdk@^17.3.0\":\n  version \"16.0.0\"\n",
    );
    let bl = dir.join(".upgrade-radar.baseline.json");
    let bytes = "{\"version\":1,\"findings\":[{\"rule_id\":\"SUR-1002\",\"file\":\"package.json\",\"line\":1,\"snippet\":\"old-entry\"}]}\n";
    fs::write(&bl, bytes).unwrap();

    let (r, m) = scan(&dir);
    assert!(!r.errors.is_empty());
    assert!(
        sur(&r).is_empty(),
        "stale yarn must not be resolution: {:?}",
        sur(&r)
    );
    assert!(m.protected_files.contains("package.json"));
    let old = Baseline::load(&bl).unwrap();
    let (merged, preserved) = Baseline::merged_refresh(
        old.as_ref(),
        &r.findings,
        &r.skipped,
        m.source_files_scanned,
        &m.protected_files,
        m.scope_incomplete,
    )
    .unwrap();
    assert_eq!(preserved, 1);
    assert_eq!(merged.len(), 1);
    assert_eq!(
        fs::read(&bl).unwrap(),
        bytes.as_bytes(),
        "refresh computation writes nothing"
    );
    merged.write(&bl).unwrap();
    assert_eq!(Baseline::load(&bl).unwrap().unwrap().len(), 1);

    // Refused nearer lock does not fall back to a valid ancestor.
    let dir = project("ancestor");
    write(&dir, "sub/package.json", JS);
    write(&dir, "package-lock.json", &lock_v3("16.0.0"));
    write(&dir, "real.lock", &lock_v3("16.0.0"));
    symlink(dir.join("real.lock"), dir.join("sub/package-lock.json")).unwrap();
    let (r, m) = scan(&dir);
    assert!(!r.errors.is_empty());
    assert!(
        sur(&r).is_empty(),
        "ancestor must not replace refused nearer lock"
    );
    assert!(m.protected_files.contains("sub/package.json"));
    assert!(m
        .companion_outcomes
        .iter()
        .any(|o| o.status == CompanionStatus::Refused));
}

#[test]
fn standalone_lockfile_is_not_scope_and_cargo_wrong_types_error() {
    let dir = project("standalone");
    write(&dir, "Cargo.lock", "garbage = true\n");
    let (_, m) = scan(&dir);
    assert_eq!(
        m.source_files_scanned, 0,
        "unconsulted lockfile is not scope"
    );

    let dir = project("cargo-types");
    write(
        &dir,
        "Cargo.toml",
        "[package]\nname = 123\nversion = \"0.1.0\"\n[dependencies]\nstellar-xdr = \"30\"\n",
    );
    let (r, m) = scan(&dir);
    assert!(!r.errors.is_empty(), "package.name wrong type");
    assert!(m.protected_files.contains("Cargo.toml"));

    write(
        &dir,
        "Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nstellar-xdr = \"30\"\n",
    );
    write(
        &dir,
        "Cargo.lock",
        "version = 3\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [123]\n",
    );
    let (r, m) = scan(&dir);
    assert!(!r.errors.is_empty(), "lock dependencies wrong type");
    assert!(m.protected_files.contains("Cargo.toml"));

    // Valid Cargo control still resolves an old lock.
    write(&dir, "Cargo.lock", "version = 3\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"stellar-xdr 22.0.0\"]\n[[package]]\nname = \"stellar-xdr\"\nversion = \"22.0.0\"\n");
    let (r, _) = scan(&dir);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(sur(&r).len(), 1);
}

#[test]
fn unsupported_verdicts_are_manual_review_not_clean() {
    let dir = project("manual");
    write(&dir, "requirements.txt", "stellar-sdk==10.0.0\n");
    write(
        &dir,
        "go/go.mod",
        "module x\nrequire github.com/stellar/go v0.1.0\n",
    );
    write(
        &dir,
        "mix/mix.exs",
        "defp deps do [{:stellar_sdk, \"~> 0.23\"}] end\n",
    );
    let (r, _) = scan(&dir);
    assert_eq!(sur(&r).len(), 3, "{:?}", r.findings);
    assert!(sur(&r)
        .iter()
        .all(|f| f.kind == stellar_upgrade_radar::report::Kind::ManualReview));
}

#[test]
fn unreadable_companion_is_error_not_absent() {
    // Real privilege drop when the test runner is root; a non-root runner
    // is already denied by mode 000. No silent skip either way.
    let dir = project("perm");
    write(&dir, "package.json", JS);
    write(&dir, "package-lock.json", &lock_v3("16.0.0"));
    fs::set_permissions(
        dir.join("package-lock.json"),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let bin = dir.join("radar-bin");
    fs::copy(env!("CARGO_BIN_EXE_stellar-upgrade-radar"), &bin).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let uid = String::from_utf8(Command::new("id").arg("-u").output().unwrap().stdout).unwrap();
    let out = if uid.trim() == "0" {
        Command::new("setpriv")
            .args(["--reuid=nobody", "--regid=nogroup", "--clear-groups"])
            .arg(&bin)
            .args(["check"])
            .arg(&dir)
            .args(["--format", "json"])
            .output()
            .unwrap()
    } else {
        Command::new(&bin)
            .args(["check"])
            .arg(&dir)
            .args(["--format", "json"])
            .output()
            .unwrap()
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("ERROR:"),
        "uid={} status={} stdout={stdout} stderr={}",
        uid.trim(),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("package-lock.json"), "{stdout}");
}

#[test]
fn or_constraint_multiline_python_and_unsupported_errors() {
    // The false-clean: a Ready first alternative must not hide an old one.
    let dir = project("or");
    write(
        &dir,
        "package.json",
        "{\"dependencies\":{\"@stellar/stellar-sdk\":\"17.3.0 || 12.0.0\"}}\n",
    );
    let (r, _) = scan(&dir);
    assert_eq!(sur(&r).len(), 1, "{:?}", r.findings);
    assert!(r.errors.is_empty(), "{:?}", r.errors);

    // Unsupported specifier: typed report error + protected file, and a
    // baseline refresh preserves the old entry instead of going clean.
    write(
        &dir,
        "package.json",
        "{\"dependencies\":{\"@stellar/stellar-sdk\":\"latest\",\"react\":\"latest\"}}\n",
    );
    let bl = dir.join(".upgrade-radar.baseline.json");
    fs::write(&bl, "{\"version\":1,\"findings\":[{\"rule_id\":\"SUR-1002\",\"file\":\"package.json\",\"line\":1,\"snippet\":\"old-entry\"}]}\n").unwrap();
    let (r, m) = scan(&dir);
    assert!(!r.errors.is_empty(), "unsupported must error");
    assert!(m.protected_files.contains("package.json"));
    let old = Baseline::load(&bl).unwrap();
    let (merged, preserved) = Baseline::merged_refresh(
        old.as_ref(),
        &r.findings,
        &r.skipped,
        m.source_files_scanned,
        &m.protected_files,
        m.scope_incomplete,
    )
    .unwrap();
    assert_eq!(preserved, 1);
    assert_eq!(merged.len(), 1);

    // Common multiline Python array is a finding, not a silent skip.
    let dir = project("pymulti");
    write(
        &dir,
        "pyproject.toml",
        "[project]\nname = \"app\"\ndependencies = [\n  \"requests>=2\",\n  \"stellar-sdk>=10\",\n]\n",
    );
    let (r, _) = scan(&dir);
    assert_eq!(sur(&r).len(), 1, "{:?}", r.findings);
    assert!(r.errors.is_empty(), "{:?}", r.errors);

    // Unintelligible Stellar declarations error across ecosystems;
    // ordinary non-Stellar manifests stay clean.
    write(
        &dir,
        "pyproject.toml",
        "[project]\ndependencies = [\"stellar-sdk>=\"]\n",
    );
    write(
        &dir,
        "go/go.mod",
        "module m\nrequire github.com/stellar/go-stellar-sdk\n",
    );
    write(
        &dir,
        "mix/mix.exs",
        "defp deps do [{:stellar_sdk, @stellar_version}] end\n",
    );
    let (r, m) = scan(&dir);
    assert_eq!(r.errors.len(), 3, "{:?}", r.errors);
    for f in ["pyproject.toml", "go/go.mod", "mix/mix.exs"] {
        assert!(m.protected_files.contains(f), "{f}");
    }
}
