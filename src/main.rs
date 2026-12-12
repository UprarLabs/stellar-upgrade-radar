//! stellar-upgrade-radar CLI.
//!
//! Exit codes:
//! - 0: scan completed with no findings at/above the severity threshold
//!   (an empty/generic-text-only root and known skipped files can still
//!   exit 0; see README — 0 is not proof of a non-empty scan)
//! - 1: scan completed with one or more findings
//! - 2: bad input, or an incomplete/errored scan (scope could not be
//!   established, malformed dispatched manifest, root changed, baseline
//!   unavailable/refused). 2 beats 1: findings may also be present, and
//!   the result must never be treated as clean.

use clap::{Parser, Subcommand, ValueEnum};
use std::path::Path;
use std::process::ExitCode;

use stellar_upgrade_radar::baseline::Baseline;
use stellar_upgrade_radar::config::Config;
use stellar_upgrade_radar::{
    analyze_with_metadata, known_rule_ids, parse_severity, RootKind, RootSnapshot, ScanOptions,
};

#[derive(Parser)]
#[command(
    name = "stellar-upgrade-radar",
    version,
    about = "Narrow static linter for six named Stellar Protocol 30 patterns.",
    long_about = "Looks for six specific kinds of static evidence: literal strkey allowlists, \
                  selected SDK/XDR dependency versions, brace-delimited StellarValue arm \
                  enumeration, whole-second close-time candidates, plain-Address contract \
                  parameters, and one same-line MuxedAddress storage-key shape. This is not a \
                  general Protocol 30 compatibility or application-readiness verdict, performs \
                  static analysis only, and does not replace integration testing."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a project directory for the six named Protocol 30 patterns.
    Check {
        /// Project root to scan. Defaults to the current directory.
        #[arg(default_value = ".")]
        path: String,
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Minimum severity to report. Lower-severity findings are dropped.
        #[arg(long, default_value = "low")]
        min_severity: String,
        /// Record the currently visible findings as the baseline
        /// (`.upgrade-radar.baseline.json` next to the scan root); later
        /// runs only fail on findings not in the baseline.
        #[arg(long)]
        baseline_write: bool,
    },
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Check {
            path,
            format,
            min_severity,
            baseline_write,
        } => match parse_severity(&min_severity) {
            Ok(sev) => run_check(&path, format, sev, baseline_write),
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        },
    }
}

fn run_check(
    path: &str,
    format: Format,
    min_severity: stellar_upgrade_radar::report::Severity,
    baseline_write: bool,
) -> ExitCode {
    let root = Path::new(path);
    // Classify the root once (with its Unix identity) and bind the whole
    // operation to it: config and baseline location, the scan shape, and
    // refresh eligibility all use this decision, so a path replaced during
    // the scan cannot turn a single-file or special-file invocation into a
    // directory scan or refresh. Only a genuinely missing root (NotFound)
    // stops here without a report; an inaccessible root still gets a
    // skipped-"." report below. Contents may still change under a
    // concurrent writer (not race-free).
    let snapshot = RootSnapshot::capture(root);
    let root_kind = snapshot.kind();
    if root_kind == RootKind::Missing {
        eprintln!("error: path does not exist: {path}");
        return ExitCode::from(2);
    }
    let baseline_dir = if root_kind == RootKind::File {
        match root.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        }
    } else {
        root
    };
    // `.upgrade-radar.toml` at the scan root (or the file's parent dir) is
    // discovered automatically; a malformed config is a hard error, never
    // silently ignored — a typo must not widen a suppression. Boundary,
    // stated explicitly: config errors are pre-report (exit 2, no scan
    // report), unlike baseline errors, because a config decides what the
    // scan may suppress and a report produced under an unknown config
    // would be misleading.
    // Config/baseline are read only for a file/directory root still
    // identical to the snapshot: a special/inaccessible root has no
    // config, and a replaced root's config is never read silently (the
    // scan itself reports the change as an error).
    let mut root_error: Option<String> =
        if matches!(root_kind, RootKind::File | RootKind::Directory) {
            snapshot.verify_unchanged(root).err()
        } else {
            None
        };
    let mut config = match if root_error.is_none()
        && matches!(root_kind, RootKind::File | RootKind::Directory)
    {
        Config::load_from_directory(baseline_dir)
    } else {
        Ok(None)
    } {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    if let Some(config) = &config {
        if let Err(e) = config.validate(&known_rule_ids()) {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    }
    let baseline_path = baseline_dir.join(stellar_upgrade_radar::baseline::BASELINE_FILENAME);
    // A non-regular root (e.g. a FIFO) has no baseline directory to load
    // from; the scan itself reports it skipped and refresh is refused.
    // A baseline load error is deferred, never swallowed: PermissionDenied
    // does not establish whether a baseline exists, so it is not absence
    // and nothing is written — but the scan report (e.g. an unreadable
    // root skipped as ".") is still printed, then the error exits 2.
    // The report is produced without baseline suppression in that case.
    let (mut baseline, mut baseline_error) = match if root_error.is_none()
        && matches!(root_kind, RootKind::File | RootKind::Directory)
    {
        Baseline::load(&baseline_path)
    } else {
        Ok(None)
    } {
        Ok(b) => (b, None),
        Err(e) => (None, Some(e)),
    };
    // Re-verify after config/baseline loads: a swap in that window must
    // not silently supply config/baseline, and an initial failure is a
    // visible error below, never a silent config-less scan.
    if root_error.is_none() && matches!(root_kind, RootKind::File | RootKind::Directory) {
        if let Err(e) = snapshot.verify_unchanged(root) {
            root_error = Some(e);
            config = None;
            baseline = None;
        }
    }
    let opts = ScanOptions {
        config: config.as_ref(),
        // Refreshing the baseline must re-record every finding currently
        // present. Applying the old baseline first would hide previously
        // baselined findings from the report and then drop them from the
        // rewritten baseline, so they would reappear as "new" next run.
        baseline: if baseline_write {
            None
        } else {
            baseline.as_ref()
        },
        root_kind: Some(root_kind),
        root_snapshot: Some(snapshot),
        ..Default::default()
    };
    let (mut report, metadata) = analyze_with_metadata(root, min_severity, &opts);
    if let Some(e) = &root_error {
        report.push_error(format!(
            "root verification failed before the scan ({e}); config/baseline were not trusted and this is not a clean result"
        ));
        if baseline_write && baseline_error.is_none() {
            baseline_error = Some(format!(
                "refusing to write baseline: root verification failed ({e}); the existing baseline is preserved"
            ));
        }
    }
    if let Some(e) = &baseline_error {
        // In the report itself, not only stderr after it: findings were
        // not baseline-suppressed and an empty list is not clean.
        report.push_error(format!(
            "baseline unavailable, findings are unsuppressed and this report is not a clean/complete baseline result: {e}"
        ));
    }

    if baseline_write && baseline_error.is_none() && root_kind != RootKind::Directory {
        // A one-file or special-file result must never replace a project
        // baseline, whatever the path has become since classification.
        baseline_error = Some(
            "refusing to write baseline: --baseline-write requires a complete directory scan, not a single file; the existing baseline is preserved"
                .to_string(),
        );
    } else if baseline_write
        && baseline_error.is_none()
        && (!report.errors.is_empty() || !metadata.protected_files.is_empty())
    {
        // An errored scan or a protected manifest (malformed/refused
        // companion, malformed manifest, or an ununderstood SDK token)
        // refuses the refresh before any write: the existing baseline
        // stays byte-identical, rather than being rewritten by a merged
        // refresh that also records findings from an untrusted result.
        // Skipped-file warnings without errors still merge below.
        baseline_error = Some(
            "refusing to write baseline: the scan errored or a manifest assessment was protected; the existing baseline is preserved"
                .to_string(),
        );
    } else if baseline_write && baseline_error.is_none() {
        // Fail closed on incomplete scans: never replace the baseline
        // when nothing was scanned, and preserve old entries whose file
        // was skipped. The report is still printed below; the exit code
        // becomes 2 if the baseline was not safely written.
        match snapshot
            .verify_directory_unchanged(root)
            .map_err(|e| {
                format!(
                    "refusing to write baseline: {e}; no root was created and the existing baseline is preserved"
                )
            })
            .and_then(|()| {
                Baseline::merged_refresh(
            baseline.as_ref(),
            &report.findings,
            &report.skipped,
            metadata.source_files_scanned,
            &metadata.protected_files,
                    metadata.scope_incomplete,
                )
            }) {
            Ok((new_baseline, preserved)) => match new_baseline.write(&baseline_path) {
                Ok(()) => eprintln!(
                    "baseline: recorded {} finding(s) in {}{}",
                    new_baseline.len(),
                    baseline_path.display(),
                    if preserved > 0 {
                        format!(" ({preserved} preserved for skipped/protected files)")
                    } else {
                        String::new()
                    }
                ),
                Err(e) => baseline_error = Some(e),
            },
            Err(e) => baseline_error = Some(e),
        }
    }

    if let Some(e) = &baseline_error {
        // Refresh refusals/write failures too (load errors already added;
        // push_error deduplicates only exact repeats, so check first).
        if !report.errors.iter().any(|x| x.contains(e.as_str())) {
            report.push_error(e.clone());
        }
    }

    match format {
        Format::Json => match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("error: failed to serialize report: {e}");
                return ExitCode::from(2);
            }
        },
        Format::Sarif => {
            match serde_json::to_string_pretty(&stellar_upgrade_radar::sarif::to_sarif(&report)) {
                Ok(s) => println!("{s}"),
                Err(e) => {
                    eprintln!("error: failed to serialize SARIF report: {e}");
                    return ExitCode::from(2);
                }
            }
        }
        Format::Text => {
            println!(
                "stellar-upgrade-radar {} — target: {}",
                report.tool.version, report.target.path
            );
            println!(
                "protocol: {} ({})   files scanned: {}   findings: {}",
                report.target.protocol_version,
                report.target.protocol_name,
                report.summary.files_scanned,
                report.summary.findings
            );
            if report.findings.is_empty() {
                if report.errors.is_empty() && report.skipped.is_empty() {
                    println!("no findings at severity >= {min_severity:?}");
                } else {
                    println!(
                        "no findings at severity >= {min_severity:?}, but the scan was incomplete or errored (see ERROR/skipped below); this is not a clean result"
                    );
                }
            }
            for f in &report.findings {
                println!(
                    "{}  {}  {}  {}:{}",
                    f.rule_id,
                    f.severity.as_str(),
                    f.confidence.as_str(),
                    f.file,
                    f.line.map(|l| l.to_string()).unwrap_or_else(|| "-".into())
                );
                println!("    {}", f.title);
                if let Some(s) = &f.snippet {
                    println!("      | {s}");
                }
            }
            if !report.skipped.is_empty() {
                println!(
                    "skipped: {} file(s) could not be scanned (not a clean result for them)",
                    report.skipped.len()
                );
                for s in &report.skipped {
                    println!("skipped  {}  ({})", s.file, s.reason);
                }
            }
            for n in &report.notices {
                println!("{n}");
            }
            if !report.suppressed.is_empty() {
                println!(
                    "suppressed: {} finding(s) hidden by config/baseline (see --format json for details)",
                    report.suppressed.len()
                );
                for s in &report.suppressed {
                    println!(
                        "suppressed  {}  {}:{}  ({})",
                        s.rule_id,
                        s.file,
                        s.line.map(|l| l.to_string()).unwrap_or_else(|| "-".into()),
                        s.reason
                    );
                }
            }
        }
    }

    if let Some(e) = &baseline_error {
        eprintln!("error: {e}");
        ExitCode::from(2)
    } else if !report.errors.is_empty() {
        // Incomplete scope or nothing scannable: an error, never clean.
        for e in &report.errors {
            eprintln!("error: {e}");
        }
        ExitCode::from(2)
    } else if report.summary.findings > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::from(0)
    }
}
