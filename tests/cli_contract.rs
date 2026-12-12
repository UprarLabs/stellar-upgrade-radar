//! CLI end-to-end contract through the actual binary: exit codes,
//! baseline refresh gates, input safety, report/SARIF semantics.
//! Root replacement mid-scan is proven at library level in
//! scanner_integrity.rs (deterministic hook); the binary exposes no seam,
//! so that path is NOT TESTED here.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static N: AtomicUsize = AtomicUsize::new(0);
const FINDING: &str =
    "fn valid_strkey_prefix(c: char) -> bool {\n    ['G', 'M', 'C', 'B', 'X', 'T'].contains(&c)\n}\n";
const CLEAN: &str = "fn main() {}\n";
const JS: &str = "{\"dependencies\":{\"@stellar/stellar-sdk\":\"^17.3.0\"}}\n";

fn project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sur_cli_{name}_{}_{}",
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
    fs::write(&p, text).unwrap();
}
fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_stellar-upgrade-radar"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}
fn check(dir: &Path, extra: &[&str]) -> (i32, String, String) {
    let mut args = vec!["check", dir.to_str().unwrap()];
    args.extend(extra);
    run(&args)
}
fn old_baseline(dir: &Path, file: &str) -> (PathBuf, Vec<u8>) {
    let bl = dir.join(".upgrade-radar.baseline.json");
    let text = format!(
        "{{\"version\":1,\"findings\":[{{\"rule_id\":\"SUR-1002\",\"file\":\"{file}\",\"line\":1,\"snippet\":\"old-entry\"}}]}}\n"
    );
    fs::write(&bl, &text).unwrap();
    (bl, text.into_bytes())
}

#[test]
fn exit_codes_and_formats_agree() {
    let dir = project("clean");
    write(&dir, "src/lib.rs", CLEAN);
    assert_eq!(check(&dir, &[]).0, 0);

    write(&dir, "src/lib.rs", FINDING);
    assert_eq!(check(&dir, &[]).0, 1);
    assert_eq!(check(&dir, &["--format", "json"]).0, 1);
    assert_eq!(check(&dir, &["--format", "sarif"]).0, 1);

    // Finding + typed companion error: 2 beats 1 in every format.
    write(&dir, "package.json", JS);
    write(&dir, "package-lock.json", "{malformed\n");
    let (code, text, _) = check(&dir, &[]);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("ERROR:"), "{text}");
    let (code, json, _) = check(&dir, &["--format", "json"]);
    assert_eq!(code, 2);
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["schema_version"], "1.2");
    assert!(v.get("errors").is_none(), "schema 1.2 has no errors field");
    assert!(!v["findings"].as_array().unwrap().is_empty());
    let schema: serde_json::Value =
        serde_json::from_str(&fs::read_to_string("docs/report.schema.json").unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator.iter_errors(&v).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{errors:?}");
    let (code, sarif, _) = check(&dir, &["--format", "sarif"]);
    assert_eq!(code, 2);
    let s: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    assert_eq!(s["runs"][0]["invocations"][0]["executionSuccessful"], false);
}

#[test]
fn incomplete_config_and_missing_root_exit_2() {
    let dir = project("incomplete");
    write(&dir, "src/lib.rs", CLEAN);
    write(&dir, "elsewhere", "target/\n");
    symlink(dir.join("elsewhere"), dir.join(".gitignore")).unwrap();
    let (code, out, _) = check(&dir, &[]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("ERROR:"), "{out}");

    // Config failures are pre-report: exit 2, stderr, no report.
    let dir = project("config");
    write(&dir, "src/lib.rs", CLEAN);
    write(&dir, ".upgrade-radar.toml", "not = [valid\n");
    let (code, out, err) = check(&dir, &[]);
    assert_eq!(code, 2);
    assert!(out.is_empty() && !err.is_empty(), "{out} {err}");
    fs::remove_file(dir.join(".upgrade-radar.toml")).unwrap();
    write(&dir, "real.toml", "");
    symlink(dir.join("real.toml"), dir.join(".upgrade-radar.toml")).unwrap();
    assert_eq!(check(&dir, &[]).0, 2, "symlinked config refused");

    let missing = project("gone").join("nope");
    assert_eq!(check(&missing, &[]).0, 2);
    assert!(!missing.exists(), "missing root must not be created");
    assert_eq!(run(&["check", "--no-such-option"]).0, 2);
}

#[test]
fn baseline_refresh_gates_and_preservation() {
    // Valid complete refresh records, then suppresses.
    let dir = project("valid");
    write(&dir, "src/lib.rs", FINDING);
    write(&dir, "package.json", JS); // companion absent, not malformed
    let (code, _, err) = check(&dir, &["--baseline-write"]);
    assert_eq!(code, 1, "{err}");
    assert!(dir.join(".upgrade-radar.baseline.json").exists());
    assert_eq!(check(&dir, &[]).0, 0, "recorded finding suppressed");

    // Incomplete scan: refused, byte-identical.
    let dir = project("inc");
    write(&dir, "src/lib.rs", FINDING);
    write(&dir, "elsewhere", "target/\n");
    symlink(dir.join("elsewhere"), dir.join(".gitignore")).unwrap();
    let (bl, before) = old_baseline(&dir, "Cargo.toml");
    assert_eq!(check(&dir, &["--baseline-write"]).0, 2);
    assert_eq!(fs::read(&bl).unwrap(), before);

    // Companion malformed or refused: refresh is refused before any
    // write. Even with a new code finding a merged refresh would have
    // recorded, the baseline stays byte-identical and no temp remains.
    for (name, refused) in [("companion", false), ("companion-refused", true)] {
        let dir = project(name);
        write(&dir, "src/lib.rs", FINDING);
        write(&dir, "package.json", JS);
        if refused {
            write(&dir, "real.lock", "{}");
            symlink(dir.join("real.lock"), dir.join("package-lock.json")).unwrap();
        } else {
            write(&dir, "package-lock.json", "{malformed\n");
        }
        let (bl, before) = old_baseline(&dir, "package.json");
        let entries = |d: &Path| {
            let mut v: Vec<_> = fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            v.sort();
            v
        };
        let before_entries = entries(&dir);
        let (code, out, err) = check(&dir, &["--baseline-write"]);
        assert_eq!(code, 2, "{name}: {out} {err}");
        assert!(out.contains("ERROR:"), "{name}: {out}");
        assert_eq!(fs::read(&bl).unwrap(), before, "{name} byte-identical");
        assert!(String::from_utf8(before).unwrap().contains("old-entry"));
        assert_eq!(entries(&dir), before_entries, "{name}: no temp left");
    }

    // Single-file write refused byte-identical; single-file scan works.
    let dir = project("single");
    write(&dir, "lib.rs", FINDING);
    let (bl, before) = old_baseline(&dir, "Cargo.toml");
    assert_eq!(check(&dir.join("lib.rs"), &[]).0, 1);
    assert_eq!(check(&dir.join("lib.rs"), &["--baseline-write"]).0, 2);
    assert_eq!(fs::read(&bl).unwrap(), before);

    // No source scope refused byte-identical.
    let dir = project("noscope");
    write(&dir, "README.md", "# hi\n");
    let (bl, before) = old_baseline(&dir, "Cargo.toml");
    assert_eq!(check(&dir, &["--baseline-write"]).0, 2);
    assert_eq!(fs::read(&bl).unwrap(), before);

    // Malformed existing baseline: deferred error, exit 2, untouched.
    let dir = project("badbl");
    write(&dir, "src/lib.rs", CLEAN);
    write(&dir, ".upgrade-radar.baseline.json", "{nope\n");
    let (code, out, _) = check(&dir, &["--baseline-write"]);
    assert_eq!(code, 2, "{out}");
    assert_eq!(
        fs::read_to_string(dir.join(".upgrade-radar.baseline.json")).unwrap(),
        "{nope\n"
    );
}

#[test]
fn input_safety_spaces_metacharacters_leading_dash() {
    let base = project("paths");
    for name in ["with space", "semi;$(touch pwned)`x`"] {
        let dir = base.join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/lib.rs"), FINDING).unwrap();
        assert_eq!(check(&dir, &[]).0, 1, "{name}");
    }
    assert!(!base.join("pwned").exists());
    let dash = base.join("-dashproj");
    fs::create_dir_all(dash.join("src")).unwrap();
    fs::write(dash.join("src/lib.rs"), FINDING).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_stellar-upgrade-radar"))
        .current_dir(&base)
        .args(["check", "--", "-dashproj"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sdk_constraint_and_declaration_exits() {
    // An old `||` alternative is a finding (1), never the false-clean 0.
    let dir = project("or-old");
    write(
        &dir,
        "package.json",
        "{\"dependencies\":{\"@stellar/stellar-sdk\":\"17.3.0 || 12.0.0\"}}\n",
    );
    assert_eq!(check(&dir, &[]).0, 1);
    // Every alternative on the verified line stays clean, odd non-Stellar
    // specifiers included.
    write(
        &dir,
        "package.json",
        "{\"dependencies\":{\"@stellar/stellar-sdk\":\"^17.3.0 || ~17.5.0\",\"react\":\"latest\"}}\n",
    );
    assert_eq!(check(&dir, &[]).0, 0);

    // Unsupported Stellar constraint: error 2, and a baseline refresh is
    // refused byte-identical rather than recording a clean project.
    write(
        &dir,
        "package.json",
        "{\"dependencies\":{\"@stellar/stellar-sdk\":\"latest\"}}\n",
    );
    let (code, out, _) = check(&dir, &[]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("ERROR:"), "{out}");
    let (bl, before) = old_baseline(&dir, "package.json");
    assert_eq!(check(&dir, &["--baseline-write"]).0, 2);
    assert_eq!(fs::read(&bl).unwrap(), before, "baseline preserved");

    // Common multiline Python array: finding 1; unintelligible: error 2.
    let dir = project("py-multi");
    write(
        &dir,
        "pyproject.toml",
        "[project]\ndependencies = [\n  \"requests>=2\",\n  \"stellar-sdk>=10\",\n]\n",
    );
    assert_eq!(check(&dir, &[]).0, 1);
    write(
        &dir,
        "pyproject.toml",
        "[project]\ndependencies = [\"stellar-sdk>=\"]\n",
    );
    let (bl, before) = old_baseline(&dir, "pyproject.toml");
    assert_eq!(check(&dir, &[]).0, 2);
    assert_eq!(check(&dir, &["--baseline-write"]).0, 2);
    assert_eq!(fs::read(&bl).unwrap(), before, "baseline preserved");

    // Go/Elixir unintelligible Stellar declarations also exit 2.
    let dir = project("go-ex");
    write(
        &dir,
        "go.mod",
        "module m\nrequire github.com/stellar/go-stellar-sdk\n",
    );
    assert_eq!(check(&dir, &[]).0, 2);
    fs::remove_file(dir.join("go.mod")).unwrap();
    write(
        &dir,
        "mix.exs",
        "defp deps do [{:stellar_sdk, @stellar_version}] end\n",
    );
    assert_eq!(check(&dir, &[]).0, 2);
}
