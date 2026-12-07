//! Baseline mode: record the current findings; later runs only fail on
//! *new* ones.
//!
//! The baseline file (`.upgrade-radar.baseline.json`, next to the scan
//! root) stores one stable key per finding. A key is the same four fields
//! the SARIF `partialFingerprints` are built from — `(rule_id, file, line,
//! snippet)` — so a finding keeps its identity exactly as long as the
//! code it points at does not move. If the flagged code moves to another
//! line, the finding legitimately re-appears as new: baselines acknowledge
//! known findings, they do not bless a location forever.
//!
//! Workflow:
//! ```sh
//! stellar-upgrade-radar check /path/to/project --baseline-write  # record
//! stellar-upgrade-radar check /path/to/project                   # exit 0
//! ```
//!
//! Baseline suppression is auditable like config suppression: baselined
//! findings land in the report's `suppressed` array with reason
//! `baseline`, never silently dropped. Re-running with
//! `--baseline-write` re-records the currently visible findings.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::report::Finding;

/// Baseline file name, looked up next to the scan root (or, for a
/// single-file scan, in that file's parent directory).
pub const BASELINE_FILENAME: &str = ".upgrade-radar.baseline.json";

/// Current baseline file format version. Bump if the entry shape changes.
const BASELINE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct BaselineEntry {
    rule_id: String,
    file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snippet: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BaselineFile {
    version: u32,
    findings: Vec<BaselineEntry>,
}

/// The set of finding keys recorded in a baseline file.
#[derive(Debug, Default)]
pub struct Baseline {
    entries: BTreeSet<BaselineEntry>,
}

impl Baseline {
    /// Build a baseline from the findings a scan currently reports.
    pub fn from_findings(findings: &[Finding]) -> Baseline {
        Baseline {
            entries: findings.iter().map(BaselineEntry::from_finding).collect(),
        }
    }

    /// Load a baseline file. Returns `Ok(None)` when the file does not
    /// exist; `Err` with a helpful message on malformed content or a
    /// version this binary does not understand.
    pub fn load(path: &Path) -> Result<Option<Baseline>, String> {
        let Ok(text) = fs::read_to_string(path) else {
            return Ok(None);
        };
        let file: BaselineFile = serde_json::from_str(&text)
            .map_err(|e| format!("invalid baseline file {}: {e}", path.display()))?;
        if file.version != BASELINE_VERSION {
            return Err(format!(
                "unsupported baseline version {} in {} (this binary reads version {BASELINE_VERSION}); \
                 delete the file and re-run with --baseline-write",
                file.version,
                path.display()
            ));
        }
        Ok(Some(Baseline {
            entries: file.findings.into_iter().collect(),
        }))
    }

    /// Write this baseline to `path`, creating parent directories as needed.
    pub fn write(&self, path: &Path) -> Result<(), String> {
        let file = BaselineFile {
            version: BASELINE_VERSION,
            findings: self.entries.iter().cloned().collect(),
        };
        let text = serde_json::to_string_pretty(&file)
            .map_err(|e| format!("failed to serialize baseline: {e}"))?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(path, text)
            .map_err(|e| format!("failed to write baseline {}: {e}", path.display()))
    }

    /// Whether this finding was recorded in the baseline.
    pub fn contains(&self, finding: &Finding) -> bool {
        self.entries.contains(&BaselineEntry::from_finding(finding))
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

impl BaselineEntry {
    fn from_finding(f: &Finding) -> Self {
        BaselineEntry {
            rule_id: f.rule_id.clone(),
            file: f.file.clone(),
            line: f.line,
            snippet: f.snippet.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Confidence, Kind, Severity};

    fn finding(rule_id: &str, file: &str, line: usize) -> Finding {
        Finding::new(
            rule_id,
            "t",
            Severity::Medium,
            Confidence::High,
            Kind::Static,
            file,
        )
        .location(line, None, Some("snippet"))
    }

    #[test]
    fn round_trip_preserves_membership() {
        let dir = std::env::temp_dir().join("sur_baseline_roundtrip");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(BASELINE_FILENAME);
        let f = finding("SUR-1001", "src/a.rs", 3);
        let baseline = Baseline::from_findings(std::slice::from_ref(&f));
        baseline.write(&path).unwrap();
        let loaded = Baseline::load(&path).unwrap().expect("file exists");
        assert!(loaded.contains(&f));
        assert!(!loaded.contains(&finding("SUR-1001", "src/a.rs", 4)));
        assert!(!loaded.contains(&finding("SUR-1002", "src/a.rs", 3)));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn missing_file_loads_as_none() {
        let dir = std::env::temp_dir().join("sur_baseline_missing");
        assert!(Baseline::load(&dir.join("no-such-baseline.json"))
            .unwrap()
            .is_none());
    }

    #[test]
    fn malformed_baseline_is_an_error() {
        let dir = std::env::temp_dir().join("sur_baseline_malformed");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, "{ not json").unwrap();
        assert!(Baseline::load(&path).is_err());
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn wrong_version_is_an_error() {
        let dir = std::env::temp_dir().join("sur_baseline_version");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, "{\"version\": 99, \"findings\": []}").unwrap();
        let err = Baseline::load(&path).unwrap_err();
        assert!(err.contains("version 99"), "{err}");
        fs::remove_file(&path).unwrap();
    }
}
