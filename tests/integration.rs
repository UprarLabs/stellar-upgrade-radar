//! Integration tests: run the analyzer over the fixture corpus and exercise the
//! real CLI binary (exit codes and JSON output). Every assertion is checked
//! against actual output, not assumptions.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use stellar_upgrade_radar::analyze;
use stellar_upgrade_radar::report::{Finding, Kind, Severity};

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn findings() -> Vec<Finding> {
    analyze(&fixtures_root(), Severity::Info).findings
}

fn files_for(rule_id: &str) -> Vec<String> {
    findings()
        .into_iter()
        .filter(|f| f.rule_id == rule_id)
        .map(|f| f.file)
        .collect()
}

fn findings_for(rule_id: &str) -> Vec<Finding> {
    findings()
        .into_iter()
        .filter(|f| f.rule_id == rule_id)
        .collect()
}

fn rule_counts() -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for f in findings() {
        *m.entry(f.rule_id).or_insert(0) += 1;
    }
    m
}

#[test]
fn sur_1001_flags_unsafe_and_spares_safe_w_address_fixture() {
    let files = files_for("SUR-1001");
    assert!(
        files.iter().any(|f| f.ends_with("w_address_unsafe.rs")),
        "expected SUR-1001 on w_address_unsafe.rs, got {files:?}"
    );
    assert!(
        files.iter().any(|f| f.ends_with("w_address_packed.rs")),
        "packed string allowlist must be detected, got {files:?}"
    );
    for expected in [
        "w_address_string_url.rs",
        "w_address_escaped_quote.rs",
        "w_address_real_comment.rs",
    ] {
        assert!(
            files.iter().any(|f| f.ends_with(expected)),
            "genuine allowlist {expected} must be detected, got {files:?}"
        );
    }
    for safe in [
        "w_address_safe.rs",
        "w_address_palette.rs",
        "w_address_library.rs",
    ] {
        assert!(
            !files.iter().any(|f| f.ends_with(safe)),
            "SUR-1001 must not fire on {safe}, got {files:?}"
        );
    }
}

#[test]
fn sur_1002_flags_old_deps_and_spares_current_deps() {
    let files = files_for("SUR-1002");
    for expected in [
        "dep_old/Cargo.toml",
        "dep_renamed/Cargo.toml",
        "dep_strkey/Cargo.toml",
        "dep_git/Cargo.toml",
        "dep_range/Cargo.toml",
    ] {
        assert!(
            files.iter().any(|f| f.contains(expected)),
            "missing {expected}: {files:?}"
        );
    }
    for clean in ["dep_new/Cargo.toml", "dep_prefix/Cargo.toml"] {
        assert!(
            !files.iter().any(|f| f.contains(clean)),
            "SUR-1002 must not fire on {clean}, got {files:?}"
        );
    }
}

#[test]
fn sur_1002_defect_is_high_static_only_for_stellar_xdr() {
    let f = findings_for("SUR-1002");
    let dep_old = f
        .iter()
        .find(|x| x.file.contains("dep_old"))
        .expect("dep_old finding");
    assert_eq!(dep_old.severity, Severity::High);
    assert_eq!(dep_old.kind, Kind::Static);

    // soroban-sdk < 30 is NOT a contract-compatibility break.
    let dep_strkey = f
        .iter()
        .find(|x| x.file.contains("dep_strkey"))
        .expect("dep_strkey finding");
    assert_eq!(dep_strkey.severity, Severity::Low);
    assert_eq!(dep_strkey.kind, Kind::ManualReview);

    // A version range cannot be resolved statically.
    let dep_range = f
        .iter()
        .find(|x| x.file.contains("dep_range"))
        .expect("dep_range finding");
    assert_eq!(dep_range.severity, Severity::Low);
    assert_eq!(dep_range.kind, Kind::ManualReview);
}

#[test]
fn sur_1002_stale_lockfile_is_high() {
    // Manifest declares 30.0.0 but Cargo.lock resolves 28.0.1: stale lockfile.
    let f = findings_for("SUR-1002");
    let m = f
        .iter()
        .find(|x| x.file.contains("dep_lock_mismatch"))
        .expect("stale lockfile must be flagged");
    assert_eq!(m.severity, Severity::High);
    assert_eq!(m.kind, Kind::Static);
    assert!(
        m.explanation.contains("28.0.1"),
        "explanation must cite the resolved version"
    );
}

#[test]
fn sur_1002_compliant_lockfile_suppresses_range_note() {
    // A range whose lockfile resolves 30.0.0 is compliant: no finding.
    let files = files_for("SUR-1002");
    assert!(
        !files.iter().any(|f| f.contains("dep_lock_clean")),
        "lockfile resolved to 30 must suppress the range note: {files:?}"
    );
}

#[test]
fn sur_1002_workspace_field_syntax_resolves_via_lockfile() {
    // `stellar-xdr.workspace = true` must be recognized and resolved from the
    // nearest Cargo.lock; a stale lockfile is flagged.
    let files = files_for("SUR-1002");
    assert!(
        files.iter().any(|f| f.contains("dep_workspace_field")),
        "workspace field-syntax dependency must be detected: {files:?}"
    );
    let f = findings_for("SUR-1002");
    let m = f
        .iter()
        .find(|x| x.file.contains("dep_workspace_field"))
        .expect("workspace dep with stale lockfile must be flagged");
    assert_eq!(m.severity, Severity::High);
    assert_eq!(m.kind, Kind::Static);
}
#[test]
fn sur_1002_lockfile_mismatch_is_high() {
    // Manifest declares 30.0.0 but Cargo.lock still resolves 28.0.1: the stale
    // lockfile is a definite defect.
    let f = findings_for("SUR-1002");
    let m = f
        .iter()
        .find(|x| x.file.contains("dep_lock_mismatch"))
        .expect("stale lockfile must be flagged");
    assert_eq!(m.severity, Severity::High);
    assert_eq!(m.kind, Kind::Static);
}

#[test]
fn sur_1002_lockfile_compliant_suppresses_range_note() {
    // A range that resolves to 30.0.0 in the lockfile must not produce a manual
    // review note (the project is compliant).
    let files = files_for("SUR-1002");
    assert!(
        !files.iter().any(|f| f.contains("dep_lock_clean")),
        "lockfile resolved to 30 must suppress the range note: {files:?}"
    );
}

#[test]
fn sur_1002_non_rust_ecosystems() {
    let f = findings_for("SUR-1002");
    let find = |needle: &str| f.iter().find(|x| x.file.contains(needle));

    // JS: old exact pin -> Medium/Static; ready -> none.
    let js_old = find("js_old/package.json").expect("js_old finding");
    assert_eq!(js_old.severity, Severity::Medium);
    assert_eq!(js_old.kind, Kind::Static);
    assert!(js_old.explanation.contains("16.3.1"));
    assert!(
        find("js_new/package.json").is_none(),
        "ready JS SDK must not be flagged"
    );

    // JS: range resolved by the lockfile (^16.0.0 -> 16.3.1) -> Medium/Static.
    let js_lock = find("js_lock_old/package.json").expect("js_lock_old finding");
    assert_eq!(js_lock.severity, Severity::Medium);
    assert!(js_lock.explanation.contains("16.3.1"));

    // JS: a description mentioning an old version must not trigger a finding.
    assert!(
        find("js_comment/package.json").is_none(),
        "non-dependency mention must not be flagged"
    );

    // Python: no released Protocol 30 SDK -> Low/ManualReview.
    for path in ["py_req/requirements.txt", "py_pyproject/pyproject.toml"] {
        let py = find(path).unwrap_or_else(|| panic!("missing {path}"));
        assert_eq!(py.kind, Kind::ManualReview, "{path}");
        assert_eq!(py.severity, Severity::Low, "{path}");
    }

    // Go: v0.7.3 -> Medium/Static; v0.8.0 -> none.
    let go = find("go_old/go.mod").expect("go_old finding");
    assert_eq!(go.severity, Severity::Medium);
    assert_eq!(go.kind, Kind::Static);
    assert!(go.explanation.contains("v0.7.3"));
    assert!(
        find("go_new/go.mod").is_none(),
        "ready Go SDK must not be flagged"
    );

    // Elixir: no verified Protocol 30 release -> Low/ManualReview.
    let ex = find("elixir_mix/mix.exs").expect("elixir finding");
    assert_eq!(ex.kind, Kind::ManualReview);
    assert_eq!(ex.severity, Severity::Low);
}

#[test]
fn sur_1002_fix_regressions() {
    let f = findings_for("SUR-1002");
    let find = |needle: &str| f.iter().find(|x| x.file.contains(needle));

    // Python: a project/package name is not a dependency.
    assert!(
        find("py_name/pyproject.toml").is_none(),
        "a project name must not be flagged"
    );
    let pyv = find("py_name_valid/pyproject.toml").expect("valid py dep");
    assert_eq!(pyv.kind, Kind::ManualReview);

    // Go: replace-with-version is Ready; replace-path / pseudo / alt are manual.
    assert!(
        find("go_replace/go.mod").is_none(),
        "replace to v0.9.0 must be Ready"
    );
    let gpath = find("go_replace_path/go.mod").expect("replace path");
    assert_eq!(gpath.kind, Kind::ManualReview);
    let gpseudo = find("go_pseudo/go.mod").expect("pseudo-version");
    assert_eq!(gpseudo.kind, Kind::ManualReview);
    let galt = find("go_alt/go.mod").expect("alt module");
    assert_eq!(galt.kind, Kind::ManualReview);
    let gblock = find("go_require_block/go.mod").expect("require block");
    assert_eq!(gblock.severity, Severity::Medium);

    // JS nested object extracts the real version.
    assert!(
        find("js_nested/package.json").is_none(),
        "nested 17.3.0 must be Ready"
    );
    let jn = find("js_nested_old/package.json").expect("nested old");
    assert_eq!(jn.severity, Severity::Medium);
    assert!(jn.explanation.contains("16.3.1"));

    // JS monorepo: the root lockfile resolves the sub-package.
    let jm = find("js_mono_root/pkg/package.json").expect("monorepo");
    assert_eq!(jm.severity, Severity::Medium);
    assert!(jm.explanation.contains("16.3.1"));

    // JS ambiguous lockfile -> manual review, not a confident verdict.
    let ja = find("js_ambig/package.json").expect("ambiguous lockfile");
    assert_eq!(ja.kind, Kind::ManualReview);

    // Elixir git dep must not show a URL as the version.
    let ex = find("elixir_git/mix.exs").expect("elixir git dep");
    assert_eq!(ex.kind, Kind::ManualReview);
    assert!(
        !ex.explanation.contains("kommitters/stellar_sdk"),
        "must not show a URL as the version"
    );
}

#[test]
fn sur_1002_js_lockfile_search_bound() {
    // Issue #7: the JS lockfile search walks up at most 6 directories and
    // stops at a `.git` directory; both bounds are pinned here.
    let f = findings_for("SUR-1002");
    let find = |needle: &str| f.iter().find(|x| x.file.contains(needle));
    let limitations = |x: &Finding| {
        x.limitations
            .clone()
            .expect("JS SUR-1002 finding must carry limitations")
    };

    // 6 levels below the root lockfile: within the bound, resolves 16.3.1.
    let within = find("js_mono_deep/a/b/c/d/e/f/package.json").expect("6-level package");
    assert_eq!(within.severity, Severity::Medium);
    assert_eq!(within.kind, Kind::Static);
    assert!(within.explanation.contains("16.3.1"));
    let within_lim = limitations(within);
    assert!(within_lim.contains("6 directories"), "{within_lim}");
    assert!(within_lim.contains(".git"), "{within_lim}");

    // 7 levels below the root lockfile: beyond the bound, manual review.
    let beyond = find("js_mono_deep/a/b/c/d/e/f/g/package.json").expect("7-level package");
    assert_eq!(beyond.severity, Severity::Low);
    assert_eq!(beyond.kind, Kind::ManualReview);
    let beyond_lim = limitations(beyond);
    assert!(beyond_lim.contains("6 directories"), "{beyond_lim}");
    assert!(beyond_lim.contains(".git"), "{beyond_lim}");

    // A `.git` directory between the manifest and the lockfile stops the
    // walk. Git cannot track a `.git` entry inside the repo, so this case is
    // built in a temp dir instead of a committed fixture.
    let dir = std::env::temp_dir().join(format!("sur_js_git_bound_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("a/b")).unwrap();
    fs::create_dir_all(dir.join("a/.git")).unwrap();
    fs::write(
        dir.join("package-lock.json"),
        "{\n  \"packages\": {\n    \"node_modules/@stellar/stellar-sdk\": { \"version\": \"16.3.1\" }\n  }\n}\n",
    )
    .unwrap();
    fs::write(
        dir.join("a/b/package.json"),
        "{\n  \"name\": \"git-stop-pkg\",\n  \"dependencies\": {\n    \"@stellar/stellar-sdk\": \"^16.0.0\"\n  }\n}\n",
    )
    .unwrap();
    let scoped = analyze(&dir, Severity::Info);
    let stopped = scoped
        .findings
        .iter()
        .find(|x| x.file.contains("a/b/package.json"))
        .expect("git-stop package must produce a finding");
    assert_eq!(
        stopped.kind,
        Kind::ManualReview,
        "a `.git` stop must not resolve the lockfile"
    );
    assert_eq!(stopped.severity, Severity::Low);
    let stopped_lim = limitations(stopped);
    assert!(
        stopped_lim.contains(".git"),
        "limitations must name the `.git` stop: {stopped_lim}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sur_1002_prerelease_is_unknown() {
    let f = findings_for("SUR-1002");
    let find = |needle: &str| f.iter().find(|x| x.file.contains(needle));

    // At the threshold, below it, and lockfile-resolved: Unknown/ManualReview.
    for path in [
        "js_prerelease/package.json",
        "js_prerelease_below/package.json",
        "js_prerelease_lock/package.json",
    ] {
        let x = find(path).unwrap_or_else(|| panic!("missing {path}"));
        assert_eq!(x.kind, Kind::ManualReview, "{path}");
        assert_eq!(x.severity, Severity::Low, "{path}");
    }
    let g = find("go_prerelease/go.mod").expect("go prerelease");
    assert_eq!(g.kind, Kind::ManualReview);
    assert_eq!(g.severity, Severity::Low);

    // Stable thresholds unchanged.
    assert!(
        find("js_new/package.json").is_none(),
        "stable 17.3.0 must stay Ready"
    );
    assert!(
        find("go_new/go.mod").is_none(),
        "stable v0.8.0 must stay Ready"
    );
}

#[test]
fn sur_1001_sur_1003_adversarial_regressions() {
    let f1 = findings_for("SUR-1001");
    let f3 = findings_for("SUR-1003");
    let f1_has = |needle: &str| f1.iter().any(|x| x.file.ends_with(needle));
    let f3_has = |needle: &str| f3.iter().any(|x| x.file.ends_with(needle));

    // SUR-1001: four reproduced false positives must stay unflagged.
    for safe in [
        "w_address_string_context.rs",
        "w_address_prefix_identifier.rs",
        "w_address_hex_palette.rs",
        "w_address_short_string.rs",
    ] {
        assert!(!f1_has(safe), "must not flag {safe}: {f1:?}");
    }
    // SUR-1001: multi-line allowlist false negative fixed.
    assert!(
        f1_has("w_address_multiline.rs"),
        "multi-line allowlist must be flagged: {f1:?}"
    );

    // SUR-1003: arm-name-in-string false positive fixed.
    assert!(
        !f3_has("xdr_arm_string.rs"),
        "a string-literal arm value must not be flagged: {f3:?}"
    );
    // SUR-1003: trailing-comment and helper-name false negatives fixed.
    let comment = f3
        .iter()
        .find(|x| x.file.ends_with("xdr_arm_comment.rs"))
        .expect("trailing comment must still flag the legacy arm");
    assert_eq!(comment.kind, Kind::Static);
    let helper = f3
        .iter()
        .find(|x| x.file.ends_with("xdr_closetime_helper.rs"))
        .expect("a closetime_ms helper must still flag the legacy arm");
    assert_eq!(helper.kind, Kind::Static);
}

#[test]
fn sur_1005_flags_plain_address_contract_params() {
    let files = files_for("SUR-1005");
    assert!(
        files.iter().any(|f| f.contains("contract_address_plain")),
        "a contract entry point taking `Address` must be reported: {files:?}"
    );
    for safe in ["contract_address_muxed", "contract_address_helper"] {
        assert!(
            !files.iter().any(|f| f.contains(safe)),
            "SUR-1005 must not fire on {safe}: {files:?}"
        );
    }
    let f = findings_for("SUR-1005");
    let plain = f
        .iter()
        .find(|x| x.file.contains("contract_address_plain"))
        .expect("plain Address finding");
    assert_eq!(plain.severity, Severity::Low);
    assert_eq!(plain.kind, Kind::ManualReview);
    assert!(
        plain.explanation.contains("MuxedAddress"),
        "explanation must mention the MuxedAddress alternative"
    );
    assert!(
        !plain.sources.is_empty(),
        "the finding must cite CAP-84 evidence"
    );
}

#[test]
fn sur_1006_flags_muxed_address_storage_keys() {
    let files = files_for("SUR-1006");
    let has = |n: &str| files.iter().any(|f| f.contains(n));

    // MuxedAddress as key -> Medium/Static, for all three storage types.
    for expected in [
        "storage_muxed_key",
        "storage_muxed_temp",
        "storage_muxed_instance",
    ] {
        assert!(has(expected), "missing {expected}: {files:?}");
    }
    let f = findings_for("SUR-1006");
    let muxed = f
        .iter()
        .find(|x| x.file.contains("storage_muxed_key"))
        .expect("muxed key finding");
    assert_eq!(muxed.severity, Severity::Medium);
    assert_eq!(muxed.kind, Kind::Static);
    assert!(
        muxed.explanation.contains("CAP-84"),
        "explanation must cite CAP-84"
    );
    assert!(
        !muxed.sources.is_empty(),
        "the finding must cite the CAP-84 source"
    );

    // Plain Address key -> Low/ManualReview, never a static defect.
    let plain = f
        .iter()
        .find(|x| x.file.contains("storage_address_key"))
        .expect("plain address key finding");
    assert_eq!(plain.severity, Severity::Low);
    assert_eq!(plain.kind, Kind::ManualReview);

    // Converted and non-address keys must not be flagged.
    for safe in ["storage_converted_key", "storage_non_address_key"] {
        assert!(!has(safe), "SUR-1006 must not fire on {safe}: {files:?}");
    }

    // One finding per key usage.
    let muxed_count = f
        .iter()
        .filter(|x| x.file.contains("storage_muxed_key"))
        .count();
    assert_eq!(muxed_count, 1, "must not duplicate a single key usage");
}

#[test]
fn sur_1003_flags_old_xdr_and_spares_ms_aware_fixture() {
    let files = files_for("SUR-1003");
    assert!(
        files.iter().any(|f| f.ends_with("xdr_old.rs")),
        "got {files:?}"
    );
    assert!(
        !files.iter().any(|f| f.ends_with("xdr_new.rs")),
        "SUR-1003 must not fire on xdr_new.rs, got {files:?}"
    );
}

#[test]
fn sur_1003_does_not_double_report_a_line() {
    let f: Vec<Finding> = findings_for("SUR-1003")
        .into_iter()
        .filter(|x| x.file.ends_with("xdr_old.rs"))
        .collect();
    assert_eq!(
        f.iter().filter(|x| x.line == Some(3)).count(),
        1,
        "line 3 must not be reported twice: {f:?}"
    );
    assert_eq!(
        f.iter().filter(|x| x.line == Some(4)).count(),
        1,
        "line 4 must not be reported twice: {f:?}"
    );
    assert!(f.iter().all(|x| x.kind == Kind::Static));
}

#[test]
fn sur_1003_detects_the_legacy_block_in_a_mixed_file() {
    // A file with an updated decoder alongside a legacy one must still flag the
    // legacy block (and only that block).
    let files = files_for("SUR-1003");
    assert!(
        files.iter().any(|f| f.ends_with("xdr_mixed.rs")),
        "legacy block in a mixed file must be flagged: {files:?}"
    );
    let f: Vec<Finding> = findings_for("SUR-1003")
        .into_iter()
        .filter(|x| x.file.ends_with("xdr_mixed.rs"))
        .collect();
    assert_eq!(f.len(), 1, "only the legacy arm should be flagged: {f:?}");
    assert_eq!(f[0].kind, Kind::Static);
}

#[test]
fn sur_1003_fully_updated_block_is_not_flagged() {
    // A match block that handles both pre-MS and _MS arms is compliant.
    let files = files_for("SUR-1003");
    assert!(
        !files.iter().any(|f| f.ends_with("xdr_updated.rs")),
        "fully updated block must not be flagged: {files:?}"
    );
}

#[test]
fn sur_1004_flags_timestamp_assumption_and_spares_ms_aware_fixture() {
    let files = files_for("SUR-1004");
    assert!(
        files.iter().any(|f| f.ends_with("timestamp_unsafe.rs")),
        "got {files:?}"
    );
    for safe in ["timestamp_safe.rs", "timing_broad.rs"] {
        assert!(
            !files.iter().any(|f| f.ends_with(safe)),
            "SUR-1004 must not fire on {safe}, got {files:?}"
        );
    }
}

#[test]
fn clean_fixture_produces_no_findings() {
    let report = analyze(&fixtures_root().join("clean"), Severity::Info);
    assert_eq!(
        report.summary.findings, 0,
        "clean dir should be finding-free"
    );
}

#[test]
fn report_carries_stable_rule_ids_and_evidence() {
    let report = analyze(&fixtures_root(), Severity::Info);
    let ids: Vec<&str> = report.rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["SUR-1001", "SUR-1002", "SUR-1003", "SUR-1004", "SUR-1005", "SUR-1006",]
    );
    assert_eq!(report.schema_version, "1.2");
    for f in &report.findings {
        assert!(!f.sources.is_empty(), "{} lacks sources", f.rule_id);
        assert!(f.line.is_some(), "{} lacks a line number", f.rule_id);
    }
    assert!(rule_counts().contains_key("SUR-1001"));
    assert!(findings_for("SUR-1001")
        .iter()
        .all(|k| k.kind == Kind::Static));
    assert!(findings_for("SUR-1004")
        .iter()
        .all(|k| k.kind == Kind::ManualReview));
}

#[test]
fn json_report_validates_against_published_schema() {
    // #12: a fresh report generated from the fixture corpus must validate
    // against the committed schema (docs/report.schema.json). Any drift
    // between src/report.rs and the schema fails CI here, so the schema
    // and the emitter can only change together.
    let report = analyze(&fixtures_root(), Severity::Info);
    let json = serde_json::to_string(&report).expect("serialize");
    let instance: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../docs/report.schema.json"))
            .expect("committed schema parses");
    let validator = jsonschema::validator_for(&schema).expect("schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(&instance)
        .map(|e| e.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "report failed schema validation: {errors:?}\nreport: {json}"
    );
    // The schema pins the current version; a version bump must update both
    // the emitter and the schema file.
    assert_eq!(instance["schema_version"], "1.2");
    assert_eq!(
        schema["$id"].as_str().unwrap(),
        "https://github.com/UprarLabs/stellar-upgrade-radar/blob/main/docs/report.schema.json"
    );
}

#[test]
fn published_schema_rejects_missing_and_unknown_fields() {
    // Negative half of #12: prove the schema actually constrains the
    // report, so the positive test above is not vacuous.
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../docs/report.schema.json"))
            .expect("committed schema parses");
    let validator = jsonschema::validator_for(&schema).expect("schema compiles");
    let report = analyze(&fixtures_root(), Severity::Info);
    let mut instance = serde_json::to_value(&report).expect("serialize");
    let mut missing = instance.clone();
    missing.as_object_mut().unwrap().remove("schema_version");
    assert!(
        !validator.is_valid(&missing),
        "schema must require schema_version"
    );
    instance
        .as_object_mut()
        .unwrap()
        .insert("surprise_field".to_string(), serde_json::json!(true));
    assert!(
        !validator.is_valid(&instance),
        "schema must reject unknown top-level fields (additionalProperties)"
    );
}

#[test]
fn error_bearing_report_keeps_schema_1_2_and_fails_sarif_invocation() {
    // Report/error contract, independent of scanner and CLI wiring: a
    // report carrying an error must not look like a clean, successful run
    // in either machine-readable format.
    use stellar_upgrade_radar::report::Report;
    use stellar_upgrade_radar::sarif::to_sarif;

    let mut report = Report::new(".".to_string(), Vec::new());
    assert_eq!(report.schema_version, "1.2");
    let clean = to_sarif(&report);
    assert_eq!(
        clean["runs"][0]["invocations"][0]["executionSuccessful"], true,
        "a report without errors is a successful SARIF invocation"
    );

    // Identical errors are recorded once, in the typed field and in notices.
    report.push_error("scan scope incomplete".to_string());
    report.push_error("scan scope incomplete".to_string());
    assert_eq!(report.errors, vec!["scan scope incomplete".to_string()]);
    assert_eq!(
        report.notices,
        vec!["ERROR: scan scope incomplete".to_string()]
    );

    let instance = serde_json::to_value(&report).expect("serialize");
    assert_eq!(instance["schema_version"], "1.2");
    assert!(
        instance.get("errors").is_none(),
        "errors is an in-memory field, never a JSON property: {instance}"
    );
    assert_eq!(
        instance["notices"],
        serde_json::json!(["ERROR: scan scope incomplete"])
    );
    // Structural validity only: the schema accepting this report does not
    // make the scan successful; the ERROR notice above is what says so.
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../docs/report.schema.json"))
            .expect("committed schema parses");
    let validator = jsonschema::validator_for(&schema).expect("schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(&instance)
        .map(|e| e.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "error-bearing report failed schema validation: {errors:?}"
    );

    let sarif = to_sarif(&report);
    let invocation = &sarif["runs"][0]["invocations"][0];
    assert_eq!(
        invocation["executionSuccessful"], false,
        "a report with errors is not a successful SARIF invocation"
    );
    let notifications = invocation["toolExecutionNotifications"]
        .as_array()
        .expect("error notification present");
    assert_eq!(notifications.len(), 1);
    assert_eq!(notifications[0]["level"], "error");
    assert_eq!(notifications[0]["message"]["text"], "scan scope incomplete");
}

#[test]
fn json_report_is_valid_and_well_formed() {
    let report = analyze(&fixtures_root(), Severity::Info);
    let json = serde_json::to_string_pretty(&report).expect("serialize");
    let v: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(v["schema_version"], "1.2");
    assert_eq!(v["tool"]["name"], "stellar-upgrade-radar");
    assert_eq!(v["target"]["protocol_version"], 30);
    assert_eq!(v["target"]["protocol_name"], "Bell");
    assert!(v["findings"].is_array());
    assert!(v["summary"]["findings"].as_u64().unwrap() > 0);
    let sev = &v["summary"]["by_severity"];
    for key in sev.as_object().unwrap().keys() {
        assert!(
            ["critical", "high", "medium", "low", "info"].contains(&key.as_str()),
            "unexpected severity key: {key}"
        );
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_stellar-upgrade-radar")
}

#[test]
fn cli_version_prints_semver() {
    let out = Command::new(bin()).arg("--version").output().expect("run");
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("stellar-upgrade-radar 0.1.0"), "got: {s}");
}

#[test]
fn cli_help_succeeds() {
    let out = Command::new(bin()).arg("--help").output().expect("run");
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("check"), "help must document the check command");
}

#[test]
fn cli_json_scan_exits_1_and_emits_parseable_json() {
    let out = Command::new(bin())
        .args([
            "check",
            fixtures_root().to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1), "findings present => exit 1");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    assert_eq!(v["schema_version"], "1.2");
    assert!(!v["findings"].as_array().unwrap().is_empty());
}

#[test]
fn cli_exits_0_on_clean_directory() {
    let out = Command::new(bin())
        .args(["check", fixtures_root().join("clean").to_str().unwrap()])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(0), "no findings => exit 0");
}

#[test]
fn cli_exits_2_on_missing_path() {
    let out = Command::new(bin())
        .args(["check", "/definitely/not/a/real/path"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2), "bad path => exit 2");
}

#[test]
fn cli_min_severity_filters_findings() {
    let out = Command::new(bin())
        .args([
            "check",
            fixtures_root().to_str().unwrap(),
            "--format",
            "json",
            "--min-severity",
            "high",
        ])
        .output()
        .expect("run");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON");
    let ids: Vec<String> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        !ids.iter().any(|id| id == "SUR-1004"),
        "Low should be filtered: {ids:?}"
    );
    assert!(
        ids.iter().any(|id| id == "SUR-1001"),
        "High should remain: {ids:?}"
    );
}

#[test]
fn empty_and_whitespace_files_produce_no_findings() {
    // Robustness: a zero-byte file and a whitespace-only file must scan without
    // panicking and produce no findings.
    let report = analyze(&fixtures_root().join("empty"), Severity::Info);
    assert_eq!(
        report.summary.findings, 0,
        "empty/whitespace files must not produce findings"
    );
    assert!(
        report.summary.files_scanned >= 2,
        "the empty fixtures must still be scanned"
    );
}

#[test]
fn non_source_file_yields_only_manual_review_candidates() {
    // A prose file that mentions timing/address words must not produce a
    // confident static verdict; at most a Low/ManualReview candidate. This
    // pins the rule that ambiguous input is a manual-review candidate, never an
    // over-confident static finding.
    let report = analyze(&fixtures_root().join("unrelated"), Severity::Info);
    assert!(
        !report.findings.is_empty(),
        "the prose mentions a timing assumption, so a candidate is expected"
    );
    for f in &report.findings {
        assert_eq!(
            f.severity,
            Severity::Low,
            "no confident verdict on prose: {f:?}"
        );
        assert_eq!(
            f.kind,
            Kind::ManualReview,
            "prose must be a manual-review candidate: {f:?}"
        );
    }
}

#[test]
fn scan_is_deterministic_in_order_and_content() {
    let a = analyze(&fixtures_root(), Severity::Info);
    let b = analyze(&fixtures_root(), Severity::Info);
    // Findings and summary are deterministic across runs; only the report's
    // `scanned_at_epoch` timestamp differs.
    let key = |f: &Finding| {
        (
            f.rule_id.clone(),
            f.file.clone(),
            f.line,
            f.column,
            f.kind,
            f.severity,
        )
    };
    let ka: Vec<_> = a.findings.iter().map(key).collect();
    let kb: Vec<_> = b.findings.iter().map(key).collect();
    assert_eq!(
        ka, kb,
        "finding order and content must be stable across runs"
    );
    assert_eq!(a.summary.findings, b.summary.findings);
    assert_eq!(a.summary.by_rule, b.summary.by_rule);
    assert_eq!(a.summary.files_with_findings, b.summary.files_with_findings);
    // Emitted in a stable (file, rule) order.
    let mut sorted = ka.clone();
    sorted.sort_by_key(|x| (x.1.clone(), x.0.clone()));
    assert_eq!(
        ka, sorted,
        "findings must be emitted in a stable (file, rule) order"
    );
}

#[test]
fn json_summary_counts_are_consistent() {
    let report = analyze(&fixtures_root(), Severity::Info);
    let json = serde_json::to_string(&report).expect("serialize");
    let v: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    let by_rule = v["summary"]["by_rule"]
        .as_object()
        .expect("by_rule present");
    let total: u64 = by_rule.values().map(|x| x.as_u64().unwrap()).sum();
    assert_eq!(
        total,
        v["summary"]["findings"].as_u64().unwrap(),
        "by_rule must sum to findings"
    );
    assert!(
        v["summary"]["files_with_findings"].as_u64().unwrap() > 0,
        "files_with_findings must be reported"
    );
    assert!(
        v["target"]["scanned_at_epoch"].is_u64(),
        "scan metadata must be present"
    );
    assert!(
        v["notices"].as_array().is_some_and(|a| !a.is_empty()),
        "notices must be present and non-empty"
    );
    let ids: Vec<&str> = v["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        vec!["SUR-1001", "SUR-1002", "SUR-1003", "SUR-1004", "SUR-1005", "SUR-1006",]
    );
}

#[test]
fn cli_min_severity_info_shows_all_findings() {
    // The `info` floor must not filter anything, so Low findings appear.
    let out = Command::new(bin())
        .args([
            "check",
            fixtures_root().to_str().unwrap(),
            "--format",
            "json",
            "--min-severity",
            "info",
        ])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1), "findings present => exit 1");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON");
    let ids: Vec<String> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        ids.iter().any(|id| id == "SUR-1004"),
        "Low findings must be included at the info floor: {ids:?}"
    );
    assert!(
        ids.iter().any(|id| id == "SUR-1001"),
        "High findings must be included at the info floor: {ids:?}"
    );
}

#[test]
fn cli_invalid_min_severity_exits_2() {
    let out = Command::new(bin())
        .args([
            "check",
            fixtures_root().to_str().unwrap(),
            "--min-severity",
            "bogus",
        ])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2), "invalid severity => exit 2");
}

fn run_cli(args: &[&str]) -> serde_json::Value {
    let out = Command::new(bin()).args(args).output().expect("run");
    assert!(
        matches!(out.status.code(), Some(0) | Some(1)),
        "expected exit 0/1, got {:?} for {args:?}",
        out.status.code()
    );
    serde_json::from_slice(&out.stdout).expect("JSON")
}

#[test]
fn cli_sarif_output_is_well_formed() {
    let v = run_cli(&[
        "check",
        fixtures_root().to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    assert_eq!(v["version"], "2.1.0");
    assert!(v["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
    let run = &v["runs"][0];
    assert_eq!(run["columnKind"], "unicodeCodePoints");
    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "stellar-upgrade-radar");
    assert_eq!(driver["version"], "0.1.0");
    assert_eq!(
        driver["informationUri"],
        "https://github.com/UprarLabs/stellar-upgrade-radar"
    );
    let rule_ids: Vec<&str> = driver["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        rule_ids,
        vec!["SUR-1001", "SUR-1002", "SUR-1003", "SUR-1004", "SUR-1005", "SUR-1006",]
    );
    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for r in results {
        let rid = r["ruleId"].as_str().unwrap();
        assert!(
            rule_ids.contains(&rid),
            "ruleId must reference driver.rules: {r}"
        );
        let idx = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rule_ids[idx], rid, "ruleIndex must match ruleId");
        assert!(
            r["message"]["text"].as_str().is_some_and(|s| !s.is_empty()),
            "message.text must be present"
        );
        let level = r["level"].as_str().unwrap();
        assert!(
            ["error", "warning", "note", "none"].contains(&level),
            "invalid SARIF level: {level}"
        );
    }
    assert!(
        run["properties"]["notices"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "notices must be present"
    );
}

#[test]
fn cli_sarif_preserves_manual_review_kind() {
    let v = run_cli(&[
        "check",
        fixtures_root().to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    let results = v["runs"][0]["results"].as_array().unwrap();
    let mr: Vec<&serde_json::Value> = results
        .iter()
        .filter(|r| r["properties"]["kind"] == "manual_review")
        .collect();
    assert!(
        !mr.is_empty(),
        "manual_review results must be preserved, not dropped"
    );
    for r in &mr {
        assert_eq!(r["properties"]["severity"], "low");
        assert_eq!(r["properties"]["confidence"], "low");
        assert_ne!(
            r["level"], "error",
            "a manual-review candidate must not be reported as an error"
        );
    }
}

#[test]
fn cli_json_format_is_unchanged() {
    // Regression: --format json must keep the previous contract.
    let v = run_cli(&[
        "check",
        fixtures_root().to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(v["schema_version"], "1.2");
    assert_eq!(v["tool"]["name"], "stellar-upgrade-radar");
    assert_eq!(v["target"]["protocol_version"], 30);
    assert_eq!(v["target"]["protocol_name"], "Bell");
    assert!(v["findings"].is_array());
    assert!(v["summary"]["by_rule"].is_object());
    assert!(v["summary"]["files_with_findings"].is_number());
    assert!(v["notices"].as_array().is_some_and(|a| !a.is_empty()));
}

#[test]
fn cli_sarif_is_deterministic() {
    let a = run_cli(&[
        "check",
        fixtures_root().to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    let b = run_cli(&[
        "check",
        fixtures_root().to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    assert_eq!(a, b, "SARIF output must be deterministic across runs");
}

#[test]
fn cli_sarif_partial_fingerprints_are_stable() {
    let a = run_cli(&[
        "check",
        fixtures_root().to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    let b = run_cli(&[
        "check",
        fixtures_root().to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    let ids = |v: &serde_json::Value| -> Vec<String> {
        v["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                r["partialFingerprints"]["stellarUpgradeRadarStableId"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    };
    let fa = ids(&a);
    assert_eq!(fa, ids(&b), "fingerprints must be stable");
    assert!(!fa.is_empty());
    assert!(
        fa.iter()
            .all(|s| s.len() == 16 && s.chars().all(|c| c.is_ascii_hexdigit())),
        "fingerprints must be 16-hex stable ids"
    );
}

#[test]
fn cli_sarif_locations_match_snippet_columns() {
    let v = run_cli(&[
        "check",
        fixtures_root().to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    for r in v["runs"][0]["results"].as_array().unwrap() {
        let region = &r["locations"][0]["physicalLocation"]["region"];
        let start_line = region["startLine"].as_u64().unwrap();
        assert!(start_line >= 1);
        let snippet = region["snippet"]["text"].as_str().unwrap_or("");
        if let Some(sc) = region["startColumn"].as_u64() {
            // The column points at the allowlist quote: the first quote that is
            // immediately followed by a strkey prefix character.
            let bytes = snippet.as_bytes();
            let mut allowlist_quote = 0usize;
            for (i, b) in bytes.iter().enumerate() {
                if (*b == b'\'' || *b == b'"') && i + 1 < bytes.len() {
                    let next = bytes[i + 1] as char;
                    if "GMCBXT".contains(next) {
                        allowlist_quote = i;
                        break;
                    }
                }
            }
            let cp_idx = snippet[..allowlist_quote].chars().count();
            assert_eq!(
                sc,
                (cp_idx + 1) as u64,
                "startColumn must match the allowlist quote (code points): {snippet:?}"
            );
        }
    }
}

#[test]
fn cli_sarif_uri_is_percent_encoded() {
    // Paths with spaces and reserved characters must be percent-encoded, not
    // emitted raw (which would break URI resolution).
    let v = run_cli(&[
        "check",
        fixtures_root().to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    let uris: Vec<String> = v["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    let space = uris
        .iter()
        .find(|u| u.contains("spaces"))
        .expect("space path");
    assert_eq!(space, "uri_space/src%20with%20spaces.rs");
    let special = uris
        .iter()
        .find(|u| u.contains("special"))
        .expect("special path");
    assert_eq!(special, "uri_special/src%5Bspecial%5D.rs");
    let unicode = uris
        .iter()
        .find(|u| u.contains("unicode"))
        .expect("unicode path");
    assert_eq!(unicode, "unicode_column/src_%C3%A9moji.rs");
    // Ordinary paths are unchanged.
    assert!(
        uris.iter().any(|u| u == "w_address_unsafe.rs"),
        "plain paths must be unmodified: {uris:?}"
    );
}

#[test]
fn cli_sarif_unicode_column_is_codepoint_based() {
    // Non-ASCII before the allowlist quote must yield a code-point column
    // consistent with columnKind=unicodeCodePoints, not a raw byte offset.
    let v = run_cli(&[
        "check",
        fixtures_root().to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    let r = v["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .contains("same_line")
        })
        .expect("unicode same-line fixture");
    let region = &r["locations"][0]["physicalLocation"]["region"];
    let snippet = region["snippet"]["text"].as_str().unwrap();
    // Find the allowlist quote (first quote followed by G/M/C/B/X/T).
    let bytes = snippet.as_bytes();
    let mut allowlist_byte = 0usize;
    for (i, b) in bytes.iter().enumerate() {
        if (*b == b'\'' || *b == b'"') && i + 1 < bytes.len() {
            let next = bytes[i + 1] as char;
            if "GMCBXT".contains(next) {
                allowlist_byte = i;
                break;
            }
        }
    }
    let allowlist_cp = snippet[..allowlist_byte].chars().count();
    // The non-ASCII chars (é + 𐍈𐍈𐍈 = 4 code points) sit before the allowlist
    // quote, so the code-point column must be strictly smaller than the byte
    // column.
    assert_eq!(
        region["startColumn"].as_u64().unwrap(),
        (allowlist_cp + 1) as u64,
        "startColumn must be a 1-based code-point column: {snippet:?}"
    );
    assert!(
        allowlist_byte > allowlist_cp,
        "the fixture must have non-ASCII before the allowlist quote (byte {allowlist_byte} > cp {allowlist_cp})"
    );
}

#[test]
fn single_file_scan_reports_findings_and_counts_one_file() {
    // Regression (#4): a file root must scan that file, not silently return
    // an empty report.
    let file = fixtures_root().join("w_address_unsafe.rs");
    let report = analyze(&file, Severity::Info);
    assert_eq!(report.summary.files_scanned, 1);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "SUR-1001" && f.file == "w_address_unsafe.rs"),
        "single-file scan must report the file's findings: {:?}",
        report.findings
    );
    // The single-file findings are exactly the directory scan's findings for
    // that file.
    let all = findings();
    let dir_count = all
        .iter()
        .filter(|f| f.file == "w_address_unsafe.rs")
        .count();
    assert_eq!(report.findings.len(), dir_count);
    assert!(dir_count > 0, "the fixture must produce findings");
}

#[test]
fn single_clean_file_scan_reports_no_findings() {
    let file = fixtures_root().join("clean").join("safe.rs");
    let report = analyze(&file, Severity::Info);
    assert_eq!(report.summary.files_scanned, 1);
    assert_eq!(report.summary.findings, 0);
}

#[test]
fn cli_single_file_scan_exits_1_with_findings() {
    let file = fixtures_root().join("w_address_unsafe.rs");
    let out = Command::new(bin())
        .args(["check", file.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1), "findings present => exit 1");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    assert_eq!(v["summary"]["files_scanned"], 1);
    assert!(!v["findings"].as_array().unwrap().is_empty());
}

#[test]
fn cli_text_output_includes_notices() {
    // Regression (#6): the default text output must carry the same
    // static-analysis notices as the JSON and SARIF reports.
    let out = Command::new(bin())
        .args(["check", fixtures_root().join("clean").to_str().unwrap()])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(0));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("activated on mainnet on 2026-11-23"),
        "first notice missing from text output: {s}"
    );
    assert!(
        s.contains("No finding replaces an integration test against a Protocol 30 node or SDK."),
        "second notice missing from text output: {s}"
    );
    // The existing header, summary, and no-findings lines are unchanged.
    assert!(
        s.contains("stellar-upgrade-radar 0.1.0 — target:"),
        "header line changed: {s}"
    );
    assert!(
        s.contains("files scanned: 1   findings: 0"),
        "summary line changed: {s}"
    );
    assert!(
        s.contains("no findings at severity >= Low"),
        "no-findings line changed: {s}"
    );
}

#[test]
fn cli_single_clean_file_exits_0() {
    let file = fixtures_root().join("clean").join("safe.rs");
    let out = Command::new(bin())
        .args(["check", file.to_str().unwrap()])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(0), "no findings => exit 0");
}

#[test]
fn cli_json_and_text_outputs_are_unchanged_by_sarif_work() {
    // JSON keeps the plain (unencoded) relative path and its own contract.
    let v = run_cli(&[
        "check",
        fixtures_root().to_str().unwrap(),
        "--format",
        "json",
    ]);
    let files: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert!(
        files.iter().any(|f| f.ends_with("src with spaces.rs")),
        "JSON must keep the raw path: {files:?}"
    );
    assert!(files.contains(&"w_address_unsafe.rs"));
    assert_eq!(v["schema_version"], "1.2");
}

// --- Issue #16: `.upgrade-radar.toml` suppression and baseline mode ---

/// A minimal project that triggers exactly one SUR-1001 finding: a strkey
/// allowlist with >= 3 non-W chars and no W (same shape as the
/// w_address_unsafe.rs fixture).
fn sur16_project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sur16_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("src/main.rs"),
        "fn valid_prefix(c: char) -> bool {\n    ['G', 'M', 'C', 'B', 'X', 'T'].contains(&c)\n}\n",
    )
    .unwrap();
    dir
}

fn run_cli_json(args: &[&str]) -> (Option<i32>, serde_json::Value, String) {
    let out = Command::new(bin()).args(args).output().expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("stdout is JSON");
    (
        out.status.code(),
        v,
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn cli_config_suppresses_rule_by_id() {
    // Issue #16 verification: config rules = ["SUR-1001"] hides the finding.
    let dir = sur16_project("suppress_rule");
    fs::write(
        dir.join(".upgrade-radar.toml"),
        "[suppress]\nrules = [\"SUR-1001\"]\n",
    )
    .unwrap();
    let (code, v, _) = run_cli_json(&["check", dir.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code, Some(0), "suppressed finding must not fail the gate");
    assert!(v["findings"].as_array().unwrap().is_empty());
    assert_eq!(v["summary"]["findings"], 0);
    // The report with a populated `suppressed` array must still validate
    // against the published schema (schema_version 1.1 added it).
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../docs/report.schema.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator.iter_errors(&v).map(|e| e.to_string()).collect();
    assert!(
        errors.is_empty(),
        "report with suppressed failed schema: {errors:?}"
    );
    let suppressed = v["suppressed"].as_array().unwrap();
    assert_eq!(suppressed.len(), 1);
    assert_eq!(suppressed[0]["rule_id"], "SUR-1001");
    assert!(
        suppressed[0]["reason"]
            .as_str()
            .unwrap()
            .contains("config: rule SUR-1001"),
        "reason must name the rule: {}",
        suppressed[0]["reason"]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_suppresses_by_path() {
    let dir = sur16_project("suppress_path");
    fs::write(
        dir.join(".upgrade-radar.toml"),
        "[suppress]\npaths = [\"src/**\"]\n",
    )
    .unwrap();
    let (code, v, _) = run_cli_json(&["check", dir.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code, Some(0));
    assert!(v["findings"].as_array().unwrap().is_empty());
    let suppressed = v["suppressed"].as_array().unwrap();
    assert_eq!(suppressed.len(), 1);
    assert!(
        suppressed[0]["reason"]
            .as_str()
            .unwrap()
            .contains("config: path src/**"),
        "reason must name the pattern: {}",
        suppressed[0]["reason"]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_unknown_rule_exits_2() {
    // A typo in a rule id must fail loudly, never silently widen a suppression.
    let dir = sur16_project("bad_rule");
    fs::write(
        dir.join(".upgrade-radar.toml"),
        "[suppress]\nrules = [\"SUR-9999\"]\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["check", dir.to_str().unwrap()])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("SUR-9999"),
        "stderr must name the bad id: {stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_malformed_toml_exits_2() {
    let dir = sur16_project("bad_toml");
    fs::write(dir.join(".upgrade-radar.toml"), "[suppress\nrules = [\n").unwrap();
    let out = Command::new(bin())
        .args(["check", dir.to_str().unwrap()])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(".upgrade-radar.toml"),
        "stderr must point at the config: {stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_baseline_write_then_clean_and_new_finding_fails() {
    // Issue #16 verification: --baseline-write records current findings;
    // the next run exits 0; a genuinely new finding still fails the gate.
    let dir = sur16_project("baseline");
    let root = dir.to_str().unwrap();

    let (code, _, _) = run_cli_json(&["check", root, "--format", "json"]);
    assert_eq!(code, Some(1), "one finding before baselining");

    let (code, _, stderr) = run_cli_json(&["check", root, "--format", "json", "--baseline-write"]);
    assert_eq!(
        code,
        Some(1),
        "recording the baseline still reports the finding"
    );
    assert!(stderr.contains("baseline: recorded 1 finding"), "{stderr}");
    let baseline_path = dir.join(".upgrade-radar.baseline.json");
    assert!(baseline_path.exists(), "baseline file must be written");
    let baseline: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&baseline_path).unwrap()).unwrap();
    assert_eq!(baseline["version"], 1);
    assert_eq!(baseline["findings"].as_array().unwrap().len(), 1);

    let (code, v, _) = run_cli_json(&["check", root, "--format", "json"]);
    assert_eq!(code, Some(0), "nothing new after baselining");
    assert!(v["findings"].as_array().unwrap().is_empty());
    let suppressed = v["suppressed"].as_array().unwrap();
    assert_eq!(suppressed.len(), 1);
    assert_eq!(suppressed[0]["reason"], "baseline");

    // A new finding in a different file (different snippet/line) is new.
    fs::write(
        dir.join("src/extra.rs"),
        "fn other(c: char) -> bool {\n    ['G', 'M', 'C', 'X'].contains(&c)\n}\n",
    )
    .unwrap();
    let (code, v, _) = run_cli_json(&["check", root, "--format", "json"]);
    assert_eq!(code, Some(1), "a new finding must fail the gate");
    assert_eq!(v["findings"].as_array().unwrap().len(), 1);
    assert_eq!(v["findings"][0]["file"], "src/extra.rs");
    assert_eq!(v["suppressed"].as_array().unwrap().len(), 1);
    let _ = fs::remove_dir_all(&dir);
}
