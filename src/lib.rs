//! stellar-upgrade-radar — a narrow, evidence-bounded static linter for
//! six named Stellar Protocol 30 source-code and dependency patterns:
//! literal strkey allowlists, selected SDK/XDR dependency versions,
//! brace-delimited `StellarValue` arm enumeration, whole-second close-time
//! candidates, plain-`Address` contract parameters, and one same-line
//! `MuxedAddress` storage-key shape. It is not a general Protocol 30
//! compatibility or application-readiness verdict.
//!
//! Public API:
//! - [`analyze`] runs the full rule set over a directory or a single file
//!   and returns a [`Report`].
//! - [`report`], [`rules`], [`scan`], [`sources`] are exposed for tests.
//!
//! The CLI's baseline guarantees (one root snapshot, refresh eligibility,
//! deferred baseline errors, exit codes) are CLI behaviour, not library
//! invariants: direct callers of [`analyze`]/[`analyze_with_metadata`],
//! `scan::collect_files`/`scan_tree`, and `baseline::Baseline::write`
//! can bypass them and must apply their own checks (see
//! `docs/SUPPRESSION-BASELINE.md`).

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
use report::{Kind, Report, RuleDef, Severity, SuppressedFinding};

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
    /// Root classification decided once by the caller. When set, the scan
    /// does not re-classify the root, so a path replaced during the
    /// operation cannot turn a single-file or special-file invocation
    /// into a directory scan. This narrows, not closes, filesystem races:
    /// the contents read may still change under a concurrent writer.
    pub root_kind: Option<RootKind>,
    /// Full root snapshot (kind + Unix identity). When set it overrides
    /// `root_kind`: a directory/file root is verified unchanged before
    /// collection, after collection, and after all rules/companion reads, and a changed root yields an errored report
    /// with nothing scanned instead of the replacement's contents.
    /// Added after 0.1.0; external struct literals should use
    /// `..Default::default()`.
    pub root_snapshot: Option<RootSnapshot>,
    /// Deterministic test seam invoked after file collection, before
    /// rules (and their companion reads) run.
    #[doc(hidden)]
    pub after_collection_hook: Option<&'a dyn Fn()>,
}

/// What the scan root was when the operation started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootKind {
    File,
    Directory,
    /// FIFO, socket, device, or another non-regular path. Never opened,
    /// never walked as a directory, never eligible for baseline refresh.
    Special,
    /// `NotFound` only (including a dangling symlink).
    Missing,
    /// The root could not even be statted for another reason (permission
    /// on an ancestor, symlink loop, ...). Never collapsed into `Missing`.
    Inaccessible,
}

/// One root classification plus, on Unix, the directory identity
/// (device/inode) from that same stat. Binding an operation to a snapshot
/// narrows filesystem races; it does not close them (see
/// [`RootSnapshot::verify_directory_unchanged`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootSnapshot {
    kind: RootKind,
    identity: Option<(u64, u64)>,
}

impl RootSnapshot {
    /// Stat the root once (following a root symlink, as before).
    pub fn capture(root: &Path) -> RootSnapshot {
        match std::fs::metadata(root) {
            Ok(m) => RootSnapshot {
                kind: if m.is_file() {
                    RootKind::File
                } else if m.is_dir() {
                    RootKind::Directory
                } else {
                    RootKind::Special
                },
                identity: metadata_identity(&m),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => RootSnapshot {
                kind: RootKind::Missing,
                identity: None,
            },
            Err(_) => RootSnapshot {
                kind: RootKind::Inaccessible,
                identity: None,
            },
        }
    }

    pub fn kind(&self) -> RootKind {
        self.kind
    }

    /// Fail closed before a baseline refresh: the path must still be the
    /// directory that was classified. A deleted, replaced (different
    /// Unix device/inode), re-typed, or now-inaccessible root is refused;
    /// nothing is created, deleted, or modified here. Not race-free: this
    /// check and the later write are separate operations, identity is
    /// unavailable off Unix (kind only), inode reuse is possible, and
    /// contents may change under a concurrent writer at any point.
    pub fn verify_directory_unchanged(&self, root: &Path) -> Result<(), String> {
        if self.kind != RootKind::Directory {
            return Err("the scan root was not a directory when classified".to_string());
        }
        self.verify_unchanged(root)
    }

    /// The path must still be the file/directory that was classified
    /// (same kind; same Unix device/inode where available). Deleted,
    /// replaced, re-typed, or inaccessible is an error. Not race-free:
    /// checks and the work they guard are separate operations, a
    /// swap-and-swap-back between checks is not detected, identity is
    /// unavailable off Unix (kind only, so a same-kind replacement is
    /// not detected there), and contents may change at any point.
    pub fn verify_unchanged(&self, root: &Path) -> Result<(), String> {
        let m = std::fs::metadata(root).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("the scan root {} no longer exists", root.display())
            } else {
                format!(
                    "the scan root {} is no longer accessible ({e})",
                    root.display()
                )
            }
        })?;
        let kind = if m.is_file() {
            RootKind::File
        } else if m.is_dir() {
            RootKind::Directory
        } else {
            RootKind::Special
        };
        if kind != self.kind {
            return Err(format!(
                "the scan root {} changed type during the operation",
                root.display()
            ));
        }
        if let (Some(was), Some(now)) = (self.identity, metadata_identity(&m)) {
            if was != now {
                return Err(format!(
                    "the scan root {} was replaced by a different object during the operation",
                    root.display()
                ));
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
fn metadata_identity(m: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((m.dev(), m.ino()))
}
#[cfg(not(unix))]
fn metadata_identity(_m: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// Classify a root once (following a root symlink, as before).
pub fn classify_root(root: &Path) -> RootKind {
    RootSnapshot::capture(root).kind()
}

/// Like [`analyze`], but applies config suppression and baseline filtering.
/// Findings hidden by either land in `report.suppressed` with their reason
/// (never silently dropped) and do not count toward `summary.findings` or
/// the exit code; only visible findings fail a CI gate.
/// Structured scan facts the report schema does not carry, for callers
/// that must act on them (baseline refresh). Never serialized.
#[derive(Debug, Default)]
pub struct ScanMetadata {
    /// Every companion file a rule consulted, with its outcome.
    pub companion_outcomes: Vec<scan::CompanionOutcome>,
    /// Files that could not be assessed completely: a manifest with a
    /// skipped/unreadable/rejected or malformed structured companion, or
    /// an unparseable parsed manifest. All relevant lockfile candidates
    /// are consulted before resolution, and a refused companion protects
    /// its manifest even when another was read, because the refused one
    /// may have been the authoritative resolution. A genuinely absent
    /// companion never protects anything.
    pub protected_files: std::collections::BTreeSet<String>,
    /// Scan scope could not be established completely (rejected/refused
    /// `.gitignore` or a directory-entry error).
    pub scope_incomplete: bool,
    /// Non-empty code or exact dispatched manifest/lockfile files (see
    /// `FileCtx::is_scope_file`). Generic text alone establishes no
    /// project scope a baseline may be refreshed from.
    pub source_files_scanned: usize,
}

pub fn analyze_with(root: &Path, min_severity: Severity, opts: &ScanOptions) -> Report {
    analyze_with_metadata(root, min_severity, opts).0
}

/// Like [`analyze_with`], plus the structured [`ScanMetadata`].
pub fn analyze_with_metadata(
    root: &Path,
    min_severity: Severity,
    opts: &ScanOptions,
) -> (Report, ScanMetadata) {
    let mut report = Report::new(root.to_string_lossy().to_string(), rules_meta());
    let rules = rules::registry();

    // A file root scans just that one file; a directory root is walked.
    // Files that cannot be read as text are reported in `report.skipped`,
    // never silently dropped.
    // Only a Directory is ever walked. Special/Missing/Inaccessible roots
    // scan nothing and say so, whatever the path has become since the
    // caller classified it.
    let snapshot = opts.root_snapshot;
    let kind = snapshot
        .map(|s| s.kind())
        .or(opts.root_kind)
        .unwrap_or_else(|| classify_root(root));
    // With a snapshot, identity is verified before and after reading:
    // a root replaced before the scan is never scanned, and a root
    // changed during it has its results discarded. Without one (legacy
    // root_kind / plain library calls) only the kind decision binds.
    let guarded = |scan: &dyn Fn() -> (
        Vec<scan::FileCtx>,
        Vec<report::SkippedFile>,
        Vec<String>,
        bool,
    )| {
        let changed = |e: String| {
            (
                Vec::new(),
                vec![report::SkippedFile {
                    file: ".".to_string(),
                    reason: "unreadable".to_string(),
                }],
                vec![format!("{e}; nothing from the replacement was reported")],
                true,
            )
        };
        if let Some(s) = snapshot {
            if let Err(e) = s.verify_unchanged(root) {
                return changed(e);
            }
        }
        let out = scan();
        if let Some(s) = snapshot {
            if let Err(e) = s.verify_unchanged(root) {
                return changed(e);
            }
        }
        out
    };
    let (mut contexts, skipped, scan_notices, mut scope_incomplete) = match kind {
            RootKind::File => guarded(&|| match scan::context_for_single(root) {
                Ok(ctx) => (vec![ctx], Vec::new(), Vec::new(), false),
                Err(s) => (Vec::new(), vec![s], Vec::new(), false),
            }),
            RootKind::Directory => guarded(&|| scan::scan_tree_full(root)),
            kind => (
                Vec::new(),
                vec![report::SkippedFile {
                    file: ".".to_string(),
                    reason: "unreadable".to_string(),
                }],
                vec![match kind {
                    RootKind::Special => format!(
                        "scan root {} is a special file (FIFO/socket/device); it was not opened or walked",
                        root.display()
                    ),
                    RootKind::Missing => format!(
                        "scan root {} does not exist (could not be canonicalized); nothing was scanned",
                        root.display()
                    ),
                    _ => format!(
                        "scan root {} could not be statted (inaccessible, not missing); nothing was scanned",
                        root.display()
                    ),
                }],
                true,
            ),
        };
    if let Some(hook) = opts.after_collection_hook {
        hook();
    }
    report.notices.extend(scan_notices);
    report.skipped = skipped;
    let mut files_with_findings = 0;
    let mut by_rule: std::collections::HashMap<String, usize> = std::collections::HashMap::new();

    for ctx in &contexts {
        report.summary.files_scanned += 1;

        let mut file_had = false;
        for rule in &rules {
            for mut finding in rule.scan(ctx) {
                // Test/mock/fixture code is not production evidence: code-rule
                // findings there are downgraded to Low/manual-review rather
                // than asserted as defects. Dependency findings keep their
                // severity (a manifest is a manifest wherever it lives).
                if ctx.is_test_like() && finding.rule_id != "SUR-1002" {
                    finding.severity = Severity::Low;
                    finding.kind = Kind::ManualReview;
                    let note = "Test/mock/fixture file: downgraded to manual review.";
                    finding.limitations = Some(match finding.limitations.take() {
                        Some(l) => format!("{l} {note}"),
                        None => note.to_string(),
                    });
                }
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

    // Rules read companions from disk after collection, so identity is
    // verified again after ALL rules: a root replaced in that window
    // discards the whole mixed result, never reports it. Residual:
    // swap-and-swap-back between checks, content/subdirectory changes,
    // inode reuse, and non-Unix same-kind replacement.
    if let Some(snap) = snapshot.filter(|_| matches!(kind, RootKind::File | RootKind::Directory)) {
        if let Err(e) = snap.verify_unchanged(root) {
            contexts.clear();
            scope_incomplete = true;
            files_with_findings = 0;
            by_rule.clear();
            report = Report::new(root.to_string_lossy().to_string(), rules_meta());
            report.skipped = vec![report::SkippedFile {
                file: ".".to_string(),
                reason: "unreadable".to_string(),
            }];
            report.push_error(format!(
                "{e}; results (including any companion reads) were discarded, nothing from a mixed target is reported"
            ));
        }
    }
    report.summary.files_scanned = contexts.len();
    for f in &report.findings {
        *report.summary.by_severity.entry(f.severity).or_insert(0) += 1;
    }
    report.summary.files_with_findings = files_with_findings;
    report.summary.findings = report.findings.len();
    report.summary.by_rule = by_rule
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();

    // Explicit companion-file refusals (symlink / outside scan root /
    // canonicalization failure) recorded while rules ran.
    for ctx in &contexts {
        for n in ctx.companion_notices() {
            if !report.notices.contains(&n) {
                report.notices.push(n);
            }
        }
    }

    // Honest framing about the tool's present capability.
    report.notices.push(
        "Protocol 30 (Bell) activated on mainnet on 2026-11-23; this scan is \
         static and cannot detect runtime-only incompatibilities."
            .to_string(),
    );
    report.notices.push(
        "No finding replaces an integration test against a Protocol 30 node or SDK.".to_string(),
    );

    for ctx in &contexts {
        for e in ctx.assessment_errors() {
            report.push_error(e);
        }
    }
    if !contexts.iter().any(|c| c.is_scope_file()) && report.skipped.is_empty() {
        report.notices.push(
            "no source-scope files were scanned (empty, ignored-only, or generic-text-only root); a findings-free report here is not proof of a scanned project"
                .to_string(),
        );
    }
    if scope_incomplete {
        report.push_error(
            "scan scope could not be established completely; this report is incomplete and an empty findings list is not a clean result"
                .to_string(),
        );
    } else if contexts.is_empty() && !report.skipped.is_empty() {
        report.push_error(
            "no files could be scanned; this report is not a clean result (see skipped list)"
                .to_string(),
        );
    }

    let mut metadata = ScanMetadata {
        scope_incomplete,
        source_files_scanned: contexts.iter().filter(|c| c.is_scope_file()).count(),
        ..ScanMetadata::default()
    };
    for ctx in &contexts {
        if ctx.baseline_protected() {
            metadata.protected_files.insert(ctx.rel_path.clone());
        }
        for outcome in ctx.companion_outcomes() {
            if outcome.status == scan::CompanionStatus::Refused {
                metadata.protected_files.insert(outcome.manifest.clone());
            }
            if !metadata.companion_outcomes.contains(&outcome) {
                metadata.companion_outcomes.push(outcome);
            }
        }
    }
    (report, metadata)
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
