//! stellar-upgrade-radar — evidence-driven static analysis for Stellar
//! protocol upgrade compatibility and application readiness.
//!
//! Public API:
//! - [`analyze`] runs the full rule set over a directory or a single file
//!   and returns a [`Report`].
//! - [`report`], [`rules`], [`scan`], [`sources`] are exposed for tests.

pub mod baseline;
pub mod config;
pub mod report;
pub mod rules;
pub mod sarif;
pub mod scan;
pub mod sources;

use std::path::Path;

use baseline::Baseline;
use config::Config;
use report::{Report, RuleDef, Severity, SuppressedFinding};

/// Severity floor returned as findings. Findings below this severity are
/// omitted from the report (they still count toward nothing).
pub fn analyze(root: &Path, min_severity: Severity) -> Report {
    analyze_with(root, min_severity, &ScanOptions::default())
}

/// Options for [`analyze_with`]: a parsed `.upgrade-radar.toml` config and
/// a loaded baseline file. Both are `None` for a plain scan.
#[derive(Default)]
pub struct ScanOptions<'a> {
    pub config: Option<&'a Config>,
    pub baseline: Option<&'a Baseline>,
}

/// Like [`analyze`], but applies config suppression and baseline filtering.
/// Findings hidden by either land in `report.suppressed` with their reason
/// (never silently dropped) and do not count toward `summary.findings` or
/// the exit code; only visible findings fail a CI gate.
pub fn analyze_with(root: &Path, min_severity: Severity, opts: &ScanOptions) -> Report {
    let mut report = Report::new(root.to_string_lossy().to_string(), rules_meta());
    let rules = rules::registry();

    // A file root scans just that one file; a directory root is walked.
    let contexts: Vec<scan::FileCtx> = if root.is_file() {
        scan::context_for_single(root).into_iter().collect()
    } else {
        scan::collect_files(root)
            .iter()
            .filter_map(|path| scan::context_for(root, path))
            .collect()
    };
    let mut files_with_findings = 0;
    let mut by_rule: std::collections::HashMap<String, usize> = std::collections::HashMap::new();

    for ctx in &contexts {
        report.summary.files_scanned += 1;

        let mut file_had = false;
        for rule in &rules {
            for finding in rule.scan(ctx) {
                if finding.severity < min_severity {
                    continue;
                }
                if let Some(reason) = opts.config.and_then(|c| c.suppression_reason(&finding)) {
                    report
                        .suppressed
                        .push(SuppressedFinding::new(&finding, reason));
                    continue;
                }
                if let Some(baseline) = opts.baseline {
                    if baseline.contains(&finding) {
                        report
                            .suppressed
                            .push(SuppressedFinding::new(&finding, "baseline".to_string()));
                        continue;
                    }
                }
                let id = finding.rule_id.clone();
                report.findings.push(finding);
                *by_rule.entry(id).or_insert(0) += 1;
                file_had = true;
            }
        }
        if file_had {
            files_with_findings += 1;
        }
    }

    for f in &report.findings {
        *report.summary.by_severity.entry(f.severity).or_insert(0) += 1;
    }
    report.summary.files_with_findings = files_with_findings;
    report.summary.findings = report.findings.len();
    report.summary.by_rule = by_rule
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();

    // Honest framing about the tool's present capability.
    report.notices.push(
        "Protocol 30 (Bell) activated on mainnet on 2026-11-23; this scan is \
         static and cannot detect runtime-only incompatibilities."
            .to_string(),
    );
    report.notices.push(
        "No finding replaces an integration test against a Protocol 30 node or SDK.".to_string(),
    );

    report
}

/// All rule ids the scanner knows, for config validation: a config that
/// names an unknown rule is a typo, not a silent no-op.
pub fn known_rule_ids() -> Vec<String> {
    rules::registry()
        .iter()
        .map(|r| r.id().to_string())
        .collect()
}

/// Build the rule catalogue header from the registered rule list.
fn rules_meta() -> Vec<RuleDef> {
    rules::registry()
        .iter()
        .map(|r| RuleDef {
            id: r.id().to_string(),
            title: r.title().to_string(),
            description: r.description().to_string(),
            severity: r.severity(),
            status: r.status().to_string(),
            protocol: r.protocol().to_string(),
            cap: r.cap().to_string(),
            limitations: r.limitations().map(|s| s.to_string()),
        })
        .collect()
}

/// Human-readable severity parse for the CLI.
pub fn parse_severity(s: &str) -> Result<Severity, String> {
    match s.to_lowercase().as_str() {
        "critical" => Ok(Severity::Critical),
        "high" => Ok(Severity::High),
        "medium" => Ok(Severity::Medium),
        "low" => Ok(Severity::Low),
        "info" => Ok(Severity::Info),
        _ => Err(format!("unknown severity: {s}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn analyze_ends_with_notice_and_meta() {
        let dir = std::env::temp_dir().join("sur_analyze_smoke");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[dependencies]\nstellar-xdr = \"28.0.1\"\n",
        )
        .unwrap();
        let report = analyze(&dir, Severity::Info);
        assert!(!report.rules.is_empty());
        assert!(report.notices.iter().any(|n| n.contains("static")));
        let found = report.findings.iter().any(|f| f.rule_id == "SUR-1002");
        assert!(found);
    }
}
