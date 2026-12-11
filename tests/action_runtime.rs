//! Local Action runtime: executes the composite Action's actual
//! run-check.sh with the real CLI binary and the same environment
//! variables action.yml sets. This is NOT GitHub-hosted runtime
//! evidence -- composite output plumbing, cache, and toolchain steps
//! can only be proven by a hosted run.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static N: AtomicUsize = AtomicUsize::new(0);
const FINDING: &str =
    "fn valid_strkey_prefix(c: char) -> bool {\n    ['G', 'M', 'C', 'B', 'X', 'T'].contains(&c)\n}\n";

fn project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sur_action_{name}_{}_{}",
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

/// Returns (step exit code, GITHUB_OUTPUT contents, stdout).
fn run_action(path: &str, severity: &str, binary: &str, cwd: &Path) -> (i32, String, String) {
    let out_file = std::env::temp_dir().join(format!(
        "sur_action_output_{}_{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_file(&out_file);
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/actions/upgrade-radar/run-check.sh");
    let out = Command::new("bash")
        .arg(&script)
        .current_dir(cwd)
        .env("RADAR_PATH", path)
        .env("RADAR_MIN_SEVERITY", severity)
        .env("RADAR_BINARY", binary)
        .env("GITHUB_OUTPUT", &out_file)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        fs::read_to_string(&out_file).unwrap_or_default(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}
fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_stellar-upgrade-radar")
}

#[test]
fn action_maps_clean_findings_and_error() {
    let dir = project("map");
    write(&dir, "src/lib.rs", "fn main() {}\n");
    let (code, outputs, _) = run_action(dir.to_str().unwrap(), "low", bin(), &dir);
    assert_eq!((code, outputs.as_str()), (0, "exit-code=0\nstatus=clean\n"));

    // Findings: the step succeeds, the outputs carry the truth.
    write(&dir, "src/lib.rs", FINDING);
    let (code, outputs, _) = run_action(dir.to_str().unwrap(), "low", bin(), &dir);
    assert_eq!(
        (code, outputs.as_str()),
        (0, "exit-code=1\nstatus=findings\n")
    );

    // Finding + malformed companion: CLI 2 fails the step, never clean.
    write(
        &dir,
        "package.json",
        "{\"dependencies\":{\"@stellar/stellar-sdk\":\"^17.3.0\"}}\n",
    );
    write(&dir, "package-lock.json", "{malformed\n");
    let (code, outputs, stdout) = run_action(dir.to_str().unwrap(), "low", bin(), &dir);
    assert_eq!((code, outputs.as_str()), (2, "exit-code=2\nstatus=error\n"));
    assert!(stdout.contains("ERROR:"), "{stdout}");

    // The committed dogfood fixtures behave as the workflow asserts.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (rel, sev, want) in [
        ("examples/ready", "low", "exit-code=0\nstatus=clean\n"),
        (
            "examples/not-ready",
            "low",
            "exit-code=1\nstatus=findings\n",
        ),
        (
            "tests/fixtures/storage_muxed_key",
            "high",
            "exit-code=0\nstatus=clean\n",
        ),
        (
            ".github/actions/upgrade-radar/fixtures/error",
            "low",
            "exit-code=2\nstatus=error\n",
        ),
    ] {
        let (_, outputs, _) = run_action(rel, sev, bin(), root);
        assert_eq!(outputs, want, "{rel}");
    }
}

#[test]
fn action_fails_closed_on_bad_input_and_missing_binary() {
    let dir = project("bad");
    write(&dir, "src/lib.rs", "fn main() {}\n");
    for (path, sev, binary) in [
        (dir.to_str().unwrap(), "High", bin()), // allowlist is exact
        (dir.to_str().unwrap(), "bogus", bin()),
        (dir.to_str().unwrap(), "", bin()),
        ("", "low", bin()),
        ("   ", "low", bin()),
        ("/no/such/path/here", "low", bin()),
        (dir.to_str().unwrap(), "low", "/no/such/binary"),
    ] {
        let (code, outputs, _) = run_action(path, sev, binary, &dir);
        assert_eq!(code, 2, "{path:?} {sev:?}");
        assert!(outputs.contains("status=error"), "{outputs}");
        assert!(!outputs.contains("clean"), "{outputs}");
    }
    // A binary that dies with an unexpected code is an error, not clean.
    let fake = dir.join("fake.sh");
    fs::write(&fake, "#!/bin/sh\nexit 101\n").unwrap();
    std::process::Command::new("chmod")
        .args(["+x"])
        .arg(&fake)
        .status()
        .unwrap();
    let (code, outputs, _) = run_action(dir.to_str().unwrap(), "low", fake.to_str().unwrap(), &dir);
    assert_eq!(
        (code, outputs.as_str()),
        (2, "exit-code=101\nstatus=error\n")
    );
}

#[test]
fn action_passes_hostile_paths_literally() {
    let base = project("paths");
    for name in ["with space", "semi;$(touch pwned)", "new\nline"] {
        let dir = base.join(name);
        write(&dir, "src/lib.rs", FINDING);
        let (code, outputs, _) = run_action(dir.to_str().unwrap(), "low", bin(), &base);
        assert_eq!(
            (code, outputs.as_str()),
            (0, "exit-code=1\nstatus=findings\n"),
            "{name:?}"
        );
    }
    assert!(
        !base.join("pwned").exists(),
        "metacharacters must not execute"
    );
    // Leading dash, relative, through the script's `--`.
    let dir = base.join("-dash");
    write(&dir, "src/lib.rs", FINDING);
    let (code, outputs, _) = run_action("-dash", "low", bin(), &base);
    assert_eq!(
        (code, outputs.as_str()),
        (0, "exit-code=1\nstatus=findings\n")
    );
}
