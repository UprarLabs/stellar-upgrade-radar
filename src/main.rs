//! stellar-upgrade-radar CLI.
//!
//! Exit codes:
//! - 0: scan completed with no findings at/above the severity threshold
//! - 1: one or more findings at/above the severity threshold
//! - 2: bad input, IO error, or internal failure

use clap::{Parser, Subcommand, ValueEnum};
use std::path::Path;
use std::process::ExitCode;

use stellar_upgrade_radar::baseline::Baseline;
use stellar_upgrade_radar::config::Config;
use stellar_upgrade_radar::{analyze_with, known_rule_ids, parse_severity, ScanOptions};

#[derive(Parser)]
#[command(
    name = "stellar-upgrade-radar",
    version,
    about = "Evidence-driven static analysis for Stellar protocol upgrade compatibility.",
    long_about = "Scans a Stellar project for evidence of Protocol 30 (CAP-84 W-addresses, \
                  CAP-88 millisecond close times) upgrade-readiness risks. Emits a JSON report \
                  with stable rule IDs, severities, confidences and file/line evidence. This tool \
                  performs static analysis only and does not replace integration testing."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a project directory for upgrade-readiness findings.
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
    if !root.exists() {
        eprintln!("error: path does not exist: {path}");
        return ExitCode::from(2);
    }
    // `.upgrade-radar.toml` at the scan root (or the file's parent dir) is
    // discovered automatically; a malformed config is a hard error, never
    // silently ignored — a typo must not widen a suppression.
    let config = match Config::load_from_root(root) {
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
    let baseline_dir = if root.is_file() {
        root.parent().unwrap_or(Path::new("."))
    } else {
        root
    };
    let baseline_path = baseline_dir.join(stellar_upgrade_radar::baseline::BASELINE_FILENAME);
    let baseline = match Baseline::load(&baseline_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let opts = ScanOptions {
        config: config.as_ref(),
        baseline: baseline.as_ref(),
        ..ScanOptions::default()
    };
    let report = analyze_with(root, min_severity, &opts);

    if baseline_write {
        // Re-record the currently visible findings (post-suppression, so
        // config-suppressed findings never leak into the baseline).
        let new_baseline = Baseline::from_findings(&report.findings);
        if let Err(e) = new_baseline.write(&baseline_path) {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
        eprintln!(
            "baseline: recorded {} finding(s) in {}",
            new_baseline.len(),
            baseline_path.display()
        );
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
                println!("no findings at severity >= {min_severity:?}");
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

    if report.summary.findings > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::from(0)
    }
}
