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
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::report::{Finding, SkippedFile};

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

    /// Refresh without data loss on an incomplete scan.
    ///
    /// - Nothing scanned, the root itself skipped, or scan scope that
    ///   could not be established completely (a rejected/refused
    ///   `.gitignore`, a directory-entry error): refuse (`Err`); the old
    ///   baseline must be left untouched by the caller. An empty root is
    ///   never a valid full scan.
    /// - Partial scan: findings from scanned files replace their old
    ///   entries, while old entries for skipped files (or files under a
    ///   skipped directory) and for manifests in `protected_files` (a
    ///   companion was skipped/unreadable/rejected) are preserved
    ///   carried over (re-serialized). Deleted or now-gitignored files are not skipped, so
    ///   their entries drop.
    /// - Complete scan: exactly the current findings.
    ///
    /// Returns the merged baseline and how many old entries were preserved
    /// because their file could not be scanned.
    pub fn merged_refresh(
        old: Option<&Baseline>,
        findings: &[Finding],
        skipped: &[SkippedFile],
        files_scanned: usize,
        protected_files: &BTreeSet<String>,
        scope_incomplete: bool,
    ) -> Result<(Baseline, usize), String> {
        if files_scanned == 0 {
            return Err(
                "refusing to write baseline: no files were scanned, so no valid full-scan scope was established; the existing baseline is preserved"
                    .to_string(),
            );
        }
        if scope_incomplete {
            return Err(
                "refusing to write baseline: scan scope could not be established completely (see notices); the existing baseline is preserved"
                    .to_string(),
            );
        }
        if skipped.iter().any(|s| s.file == ".") {
            return Err(
                "refusing to write baseline: the scan root itself could not be scanned; the existing baseline is preserved"
                    .to_string(),
            );
        }
        let mut entries: BTreeSet<BaselineEntry> =
            findings.iter().map(BaselineEntry::from_finding).collect();
        let mut preserved = 0usize;
        if let Some(old) = old {
            for e in &old.entries {
                let unscanned = protected_files.contains(&e.file)
                    || skipped
                        .iter()
                        .any(|s| e.file == s.file || e.file.starts_with(&format!("{}/", s.file)));
                if unscanned && entries.insert(e.clone()) {
                    preserved += 1;
                }
            }
        }
        Ok((Baseline { entries }, preserved))
    }

    /// Load a baseline file. Returns `Ok(None)` only when the file does
    /// not exist; `Err` on any other stat/read error, malformed content, or a
    /// version this binary does not understand.
    pub fn load(path: &Path) -> Result<Option<Baseline>, String> {
        Self::load_with(path, &|p| fs::symlink_metadata(p))
    }

    /// `load` with an injectable stat, so tests can prove error handling
    /// (e.g. PermissionDenied) even when running as root. Private.
    fn load_with(
        path: &Path,
        stat_fn: &dyn Fn(&Path) -> io::Result<fs::Metadata>,
    ) -> Result<Option<Baseline>, String> {
        match stat_fn(path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "baseline file {} is a symlink; refusing to follow it",
                    path.display()
                ))
            }
            Ok(m) if !m.is_file() => {
                return Err(format!(
                    "baseline file {} is not a regular file",
                    path.display()
                ))
            }
            Ok(_) => {}
            // Only a genuinely absent baseline is `None`. PermissionDenied,
            // NotADirectory, and every other error are explicit errors:
            // silently treating them as absence could overwrite a real
            // baseline on the next refresh.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot stat baseline {}: {e}", path.display())),
        }
        let text = fs::read_to_string(path)
            .map_err(|e| format!("cannot read baseline {}: {e}", path.display()))?;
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

    /// Write this baseline via an exclusively created temp file in the
    /// target directory, then rename it over the target.
    ///
    /// The temp file is created with `create_new` (O_EXCL on Unix): a
    /// pre-existing temp path — regular file, symlink, or dangling
    /// symlink — is never opened, followed, or truncated; the next
    /// candidate name is tried instead, up to a bounded number of
    /// attempts. Content is written through the exclusively created
    /// handle and synced before the rename. An existing final
    /// destination must be a regular file: symlinks and non-regular
    /// objects are refused both before writing and again just before
    /// the rename, and a stat error other than "not found" is an error,
    /// not an absence. On Unix the temp path's device/inode is also
    /// re-checked against the created handle just before the rename; a
    /// mismatch aborts the write and leaves the unexpected path exactly
    /// as found. Any failure before the rename leaves the existing
    /// baseline in place; the one failure after it — syncing the
    /// directory on Unix — reports explicitly that the baseline was
    /// already replaced. Cleanup removes the temp path only when a
    /// device/inode check matches the created file (Unix; on other
    /// platforms, where std offers no such identity check, no identity
    /// validation is performed and the temp file is left as an orphan
    /// rather than risk deleting a foreign file).
    ///
    /// Remaining limitations, stated plainly: this is not race-free.
    /// The identity check, the target check, cleanup's check-then-unlink,
    /// and the rename are separate filesystem operations, and std offers
    /// no conditional rename or unlink, so a concurrent writer who can
    /// rewrite the target directory in the remaining windows (TOCTOU,
    /// including inode reuse) is not excluded — the checks narrow the
    /// window, they do not close it. The parent directory is the
    /// caller-chosen scan root (never created by this write) and its ancestors
    /// are trusted — a symlinked parent the user pointed at is used
    /// as-is. Hard links are indistinguishable from regular files by
    /// path; there is no inter-process lock, so concurrent legitimate
    /// writers are last-rename-wins; only the permission mode of a
    /// replaced baseline is kept, not ownership, ACLs, or xattrs; an
    /// orphan temp file may remain after a failure or crash. The file is
    /// synced before rename and the directory after it on Unix, but
    /// crash durability has not been verified and is not claimed.
    pub fn write(&self, path: &Path) -> Result<(), String> {
        self.write_with(
            path,
            &temp_candidate_names(),
            &write_and_sync,
            &rename_path,
            &sync_directory,
        )
    }

    /// `write` with injectable candidate names and filesystem operations,
    /// so regression tests can force collisions and failures
    /// deterministically. Private: production always goes through
    /// `write`.
    fn write_with(
        &self,
        path: &Path,
        candidate_names: &[String],
        write_fn: &dyn Fn(&mut fs::File, &str) -> io::Result<()>,
        rename_fn: &dyn Fn(&Path, &Path) -> io::Result<()>,
        sync_dir_fn: &dyn Fn(&Path) -> io::Result<()>,
    ) -> Result<(), String> {
        let existing_permissions = validate_final_target(path)?;
        let file = BaselineFile {
            version: BASELINE_VERSION,
            findings: self.entries.iter().cloned().collect(),
        };
        let text = serde_json::to_string_pretty(&file)
            .map_err(|e| format!("failed to serialize baseline: {e}"))?;
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        // Never create the baseline directory: a root deleted after the
        // scan must not be silently recreated just to receive a baseline.
        match fs::metadata(parent) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                return Err(format!(
                    "baseline directory {} is not a directory",
                    parent.display()
                ))
            }
            Err(e) => {
                return Err(format!(
                    "baseline directory {} does not exist or is not accessible ({e}); refusing to create it",
                    parent.display()
                ))
            }
        }

        let mut created: Option<(OwnedTemp, fs::File)> = None;
        for name in candidate_names {
            let candidate = parent.join(name);
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(handle) => {
                    created = Some((OwnedTemp::new(candidate, &handle), handle));
                    break;
                }
                // Something already exists at this path. It is not ours:
                // do not open, truncate, or delete it — try the next name.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "failed to create baseline temp file in {}: {e}",
                        parent.display()
                    ))
                }
            }
        }
        let Some((temp, mut handle)) = created else {
            return Err(format!(
                "failed to write baseline {}: all {} temp-file candidates already exist; the existing baseline is preserved",
                path.display(),
                candidate_names.len()
            ));
        };

        // Keep the permission mode of the baseline being replaced, if
        // any (mode only: not ownership, ACLs, or xattrs), before any
        // content is written.
        if let Some(permissions) = existing_permissions {
            if let Err(e) = handle.set_permissions(permissions) {
                drop(handle);
                temp.cleanup();
                return Err(format!("failed to write baseline {}: {e}", path.display()));
            }
        }
        if let Err(e) = write_fn(&mut handle, &text) {
            drop(handle);
            temp.cleanup();
            return Err(format!(
                "failed to write baseline {}: {e}; the existing baseline is preserved",
                path.display()
            ));
        }
        drop(handle);
        // The path we created may have been replaced while we wrote.
        // This check and the rename below are separate operations, so
        // this narrows the race window rather than closing it; on a
        // mismatch the unexpected path is left exactly as found.
        if !temp.identity_matches() {
            return Err(format!(
                "failed to write baseline {}: the temp file was replaced during the write; the existing baseline is preserved",
                path.display()
            ));
        }
        if let Err(e) = validate_final_target(path) {
            temp.cleanup();
            return Err(e);
        }
        if let Err(e) = rename_fn(&temp.path, path) {
            temp.cleanup();
            return Err(format!(
                "failed to write baseline {}: {e}; the existing baseline is preserved",
                path.display()
            ));
        }
        sync_dir_fn(parent).map_err(|e| {
            format!(
                "baseline {} was replaced but its directory could not be synced: {e}",
                path.display()
            )
        })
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

/// How many temp-file candidate names a write tries before giving up.
const TEMP_ATTEMPTS: usize = 32;

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Candidate temp names for one write. Exclusivity (`create_new`), not
/// name secrecy, is the safety guarantee; the PID, a time nonce, and a
/// process-wide sequence only make accidental collisions rare.
fn temp_candidate_names() -> Vec<String> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    (0..TEMP_ATTEMPTS)
        .map(|i| {
            format!(
                ".upgrade-radar.baseline.json.tmp{}-{nonce:x}-{sequence}-{i}",
                std::process::id()
            )
        })
        .collect()
}

/// Whether a file name matches this tool's reserved baseline temp-file
/// pattern exactly: `.upgrade-radar.baseline.json.tmp` followed by either
/// digits only (the pre-Remediation-1 PID-only name) or
/// `<pid digits>-<hex nonce>-<sequence digits>-<attempt digits>` with the
/// attempt below `TEMP_ATTEMPTS`. A name alone cannot prove ownership:
/// this is narrow reserved-name recognition, so a user file deliberately
/// given exactly such a name is also excluded from scans (never deleted).
/// Arbitrary `.tmp` files and near-misses do not match.
pub(crate) fn is_baseline_temp_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".upgrade-radar.baseline.json.tmp") else {
        return false;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if digits(rest) {
        return true; // old PID-only name
    }
    let parts: Vec<&str> = rest.split('-').collect();
    parts.len() == 4
        && digits(parts[0])
        && !parts[1].is_empty()
        && parts[1].bytes().all(|b| b.is_ascii_hexdigit())
        && digits(parts[2])
        && parts[3].parse::<usize>().is_ok_and(|i| i < TEMP_ATTEMPTS)
        && digits(parts[3])
}

/// An existing final destination must be a regular file. Returns its
/// permissions, or `None` when it does not exist. A stat error other
/// than "not found" is an error, never treated as absence.
fn validate_final_target(path: &Path) -> Result<Option<fs::Permissions>, String> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(format!(
            "baseline file {} is a symlink; refusing to write through it",
            path.display()
        )),
        Ok(m) if !m.is_file() => Err(format!(
            "baseline file {} is not a regular file; refusing to replace it",
            path.display()
        )),
        Ok(m) => Ok(Some(m.permissions())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot stat baseline {}: {e}", path.display())),
    }
}

fn write_and_sync(handle: &mut fs::File, text: &str) -> io::Result<()> {
    handle.write_all(text.as_bytes())?;
    handle.sync_all()
}

fn rename_path(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

#[cfg(unix)]
fn sync_directory(parent: &Path) -> io::Result<()> {
    fs::File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_parent: &Path) -> io::Result<()> {
    // std has no portable directory-sync; durability is not claimed.
    Ok(())
}

/// A temp file this process created exclusively, with the identity
/// needed to prove ownership before deleting it.
struct OwnedTemp {
    path: PathBuf,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl OwnedTemp {
    fn new(path: PathBuf, handle: &fs::File) -> OwnedTemp {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            // A just-created handle always stats in practice; if it does
            // not, (0, 0) matches nothing and cleanup leaves an orphan.
            let (dev, ino) = handle
                .metadata()
                .map(|m| (m.dev(), m.ino()))
                .unwrap_or((0, 0));
            OwnedTemp { path, dev, ino }
        }
        #[cfg(not(unix))]
        {
            let _ = handle;
            OwnedTemp { path }
        }
    }

    /// Whether the path still identifies as the exact file this process
    /// created. Unix only: std offers no equivalent identity elsewhere,
    /// so non-Unix performs no validation and reports a match — a stated
    /// platform limitation, not a guarantee.
    fn identity_matches(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            fs::symlink_metadata(&self.path)
                .is_ok_and(|m| m.is_file() && m.dev() == self.dev && m.ino() == self.ino)
        }
        #[cfg(not(unix))]
        {
            true
        }
    }

    /// Remove the temp file only if an identity check matches the file
    /// this process created. The check and the unlink are separate
    /// operations, so a concurrent directory writer in that window is
    /// not excluded. On mismatch (and always on non-Unix) leave it: an
    /// orphan temp file is preferable to deleting a potentially foreign
    /// file.
    fn cleanup(self) {
        #[cfg(unix)]
        if self.identity_matches() {
            let _ = fs::remove_file(&self.path);
        }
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

    #[test]
    fn merged_refresh_preserves_under_skipped_dir_and_refuses_root() {
        let old = Baseline::from_findings(&[
            finding("SUR-1001", "locked/a.rs", 1),
            finding("SUR-1001", "gone.rs", 1),
        ]);
        let skipped = vec![SkippedFile {
            file: "locked".into(),
            reason: "unreadable".into(),
        }];
        let (merged, preserved) =
            Baseline::merged_refresh(Some(&old), &[], &skipped, 3, &BTreeSet::new(), false)
                .unwrap();
        assert_eq!(preserved, 1);
        assert_eq!(merged.len(), 1);
        let root = vec![SkippedFile {
            file: ".".into(),
            reason: "unreadable".into(),
        }];
        assert!(
            Baseline::merged_refresh(Some(&old), &[], &root, 3, &BTreeSet::new(), false).is_err()
        );
        assert!(
            Baseline::merged_refresh(Some(&old), &[], &skipped, 0, &BTreeSet::new(), false)
                .is_err()
        );
    }

    #[test]
    fn merged_refresh_refuses_incomplete_scope_and_preserves_protected_files() {
        let old = Baseline::from_findings(&[
            finding("SUR-1002", "Cargo.toml", 1),
            finding("SUR-1001", "gone.rs", 1),
        ]);
        // Incomplete scope refuses outright, however many files scanned.
        assert!(Baseline::merged_refresh(Some(&old), &[], &[], 3, &BTreeSet::new(), true).is_err());
        // A protected manifest keeps its old entry; unprotected deleted
        // files still drop.
        let protected: BTreeSet<String> = ["Cargo.toml".to_string()].into();
        let (merged, preserved) =
            Baseline::merged_refresh(Some(&old), &[], &[], 3, &protected, false).unwrap();
        assert_eq!(preserved, 1);
        assert_eq!(merged.len(), 1);
        assert!(merged.contains(&finding("SUR-1002", "Cargo.toml", 1)));
    }

    // --- Remediation 1: temp-file safety. Isolated directories,
    // deterministic candidate names, injected failures. The old
    // truncating behavior is not reproduced; these tests only assert
    // that pre-existing paths and the original baseline stay intact.

    const ORIGINAL: &[u8] = b"original baseline bytes\n";

    fn isolated_dir(name: &str) -> PathBuf {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sur_baseline_temp_{name}_{}_{sequence}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn new_baseline() -> Baseline {
        Baseline::from_findings(&[finding("SUR-1001", "src/a.rs", 3)])
    }

    #[test]
    fn pre_existing_regular_temp_is_untouched_and_next_candidate_used() {
        let dir = isolated_dir("regular");
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, ORIGINAL).unwrap();
        fs::write(dir.join("tmp0"), b"foreign").unwrap();
        new_baseline()
            .write_with(
                &path,
                &names(&["tmp0", "tmp1"]),
                &write_and_sync,
                &rename_path,
                &sync_directory,
            )
            .unwrap();
        assert_eq!(fs::read(dir.join("tmp0")).unwrap(), b"foreign");
        assert!(Baseline::load(&path).unwrap().is_some());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn repeated_collisions_then_success_and_all_taken_preserves_original() {
        let dir = isolated_dir("collisions");
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, ORIGINAL).unwrap();
        for n in ["tmp0", "tmp1", "tmp2"] {
            fs::write(dir.join(n), n).unwrap();
        }
        // Every candidate taken: refuse, touch nothing.
        let err = new_baseline()
            .write_with(
                &path,
                &names(&["tmp0", "tmp1", "tmp2"]),
                &write_and_sync,
                &rename_path,
                &sync_directory,
            )
            .unwrap_err();
        assert!(err.contains("already exist"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), ORIGINAL);
        for n in ["tmp0", "tmp1", "tmp2"] {
            assert_eq!(fs::read(dir.join(n)).unwrap(), n.as_bytes());
        }
        // One free candidate after the collisions: succeeds.
        new_baseline()
            .write_with(
                &path,
                &names(&["tmp0", "tmp1", "tmp2", "tmp3"]),
                &write_and_sync,
                &rename_path,
                &sync_directory,
            )
            .unwrap();
        assert!(Baseline::load(&path).unwrap().is_some());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn temp_symlinks_are_never_followed() {
        let base = isolated_dir("symlinks");
        let dir = base.join("project");
        fs::create_dir(&dir).unwrap();
        let outside = base.join("outside.txt");
        fs::write(&outside, b"outside bytes").unwrap();
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, ORIGINAL).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("tmp0")).unwrap();
        std::os::unix::fs::symlink(base.join("does-not-exist"), dir.join("tmp1")).unwrap();
        new_baseline()
            .write_with(
                &path,
                &names(&["tmp0", "tmp1", "tmp2"]),
                &write_and_sync,
                &rename_path,
                &sync_directory,
            )
            .unwrap();
        assert_eq!(fs::read(&outside).unwrap(), b"outside bytes");
        assert!(fs::symlink_metadata(dir.join("tmp0"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(fs::symlink_metadata(dir.join("tmp1"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(!fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(Baseline::load(&path).unwrap().is_some());
        fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn final_destination_symlink_is_rejected() {
        let base = isolated_dir("final_symlink");
        let dir = base.join("project");
        fs::create_dir(&dir).unwrap();
        let outside = base.join("outside.txt");
        fs::write(&outside, ORIGINAL).unwrap();
        let path = dir.join(BASELINE_FILENAME);
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        let err = new_baseline().write(&path).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(fs::read(&outside).unwrap(), ORIGINAL);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn write_failure_preserves_original() {
        fn failing_write(_: &mut fs::File, _: &str) -> io::Result<()> {
            Err(io::Error::other("injected write failure"))
        }
        let dir = isolated_dir("write_failure");
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, ORIGINAL).unwrap();
        assert!(new_baseline()
            .write_with(
                &path,
                &names(&["tmp0"]),
                &failing_write,
                &rename_path,
                &sync_directory
            )
            .is_err());
        assert_eq!(fs::read(&path).unwrap(), ORIGINAL);
        #[cfg(unix)]
        assert!(!dir.join("tmp0").exists(), "own temp file cleaned up");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn replacement_failure_preserves_original() {
        fn failing_rename(_: &Path, _: &Path) -> io::Result<()> {
            Err(io::Error::other("injected rename failure"))
        }
        let dir = isolated_dir("rename_failure");
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, ORIGINAL).unwrap();
        assert!(new_baseline()
            .write_with(
                &path,
                &names(&["tmp0"]),
                &write_and_sync,
                &failing_rename,
                &sync_directory
            )
            .is_err());
        assert_eq!(fs::read(&path).unwrap(), ORIGINAL);
        #[cfg(unix)]
        assert!(!dir.join("tmp0").exists(), "own temp file cleaned up");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_never_deletes_a_foreign_file() {
        let dir = isolated_dir("cleanup_foreign");
        let foreign = dir.join("tmp0");
        fs::write(&foreign, b"foreign").unwrap();
        // Identity that cannot match the file at the path.
        OwnedTemp {
            path: foreign.clone(),
            dev: 0,
            ino: 0,
        }
        .cleanup();
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn successful_write_round_trip_in_isolated_dir() {
        let dir = isolated_dir("round_trip");
        let path = dir.join(BASELINE_FILENAME);
        let f = finding("SUR-1001", "src/a.rs", 3);
        Baseline::from_findings(std::slice::from_ref(&f))
            .write(&path)
            .unwrap();
        let loaded = Baseline::load(&path).unwrap().expect("file exists");
        assert!(loaded.contains(&f));
        // No temp file of ours is left behind on success.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    // --- Remediation 1A: identity before rename, final target type,
    // failure-after-rename reporting.

    #[cfg(unix)]
    #[test]
    fn temp_replaced_with_regular_file_before_rename_is_refused() {
        let dir = isolated_dir("temp_replaced_regular");
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, ORIGINAL).unwrap();
        // Foreign file created while the temp exists, so its inode
        // provably differs; then renamed over the temp path mid-write.
        let temp = dir.join("tmp0");
        let foreign = dir.join("foreign");
        let write_fn = |handle: &mut fs::File, text: &str| -> io::Result<()> {
            write_and_sync(handle, text)?;
            fs::write(&foreign, b"foreign bytes")?;
            fs::rename(&foreign, &temp)
        };
        let err = new_baseline()
            .write_with(
                &path,
                &names(&["tmp0"]),
                &write_fn,
                &rename_path,
                &sync_directory,
            )
            .unwrap_err();
        assert!(err.contains("replaced during the write"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), ORIGINAL);
        // The unexpected path is left exactly as found, never deleted.
        assert_eq!(fs::read(dir.join("tmp0")).unwrap(), b"foreign bytes");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn temp_replaced_with_symlink_before_rename_is_refused() {
        let base = isolated_dir("temp_replaced_symlink");
        let dir = base.join("project");
        fs::create_dir(&dir).unwrap();
        let outside = base.join("outside.txt");
        fs::write(&outside, b"outside bytes").unwrap();
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, ORIGINAL).unwrap();
        let temp = dir.join("tmp0");
        let link = dir.join("link");
        let outside2 = outside.clone();
        let write_fn = |handle: &mut fs::File, text: &str| -> io::Result<()> {
            write_and_sync(handle, text)?;
            std::os::unix::fs::symlink(&outside2, &link)?;
            fs::rename(&link, &temp)
        };
        let err = new_baseline()
            .write_with(
                &path,
                &names(&["tmp0"]),
                &write_fn,
                &rename_path,
                &sync_directory,
            )
            .unwrap_err();
        assert!(err.contains("replaced during the write"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), ORIGINAL);
        assert_eq!(fs::read(&outside).unwrap(), b"outside bytes");
        assert!(fs::symlink_metadata(dir.join("tmp0"))
            .unwrap()
            .file_type()
            .is_symlink());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn final_destination_directory_is_rejected() {
        let dir = isolated_dir("final_dir");
        let path = dir.join(BASELINE_FILENAME);
        fs::create_dir(&path).unwrap();
        let err = new_baseline().write(&path).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        assert!(path.is_dir());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn final_destination_fifo_and_socket_are_rejected() {
        use std::os::unix::fs::FileTypeExt as _;
        let dir = isolated_dir("final_fifo");
        let path = dir.join(BASELINE_FILENAME);
        assert!(std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success());
        let err = new_baseline().write(&path).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_fifo());
        fs::remove_file(&path).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let err = new_baseline().write(&path).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn final_target_stat_error_is_not_absence() {
        let dir = isolated_dir("stat_error");
        let file = dir.join("regular");
        fs::write(&file, ORIGINAL).unwrap();
        // Stat under a regular file fails with NotADirectory.
        let err = new_baseline()
            .write(&file.join(BASELINE_FILENAME))
            .unwrap_err();
        assert!(err.contains("cannot stat"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), ORIGINAL);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn directory_sync_failure_reports_replacement_already_occurred() {
        fn failing_sync(_: &Path) -> io::Result<()> {
            Err(io::Error::other("injected sync failure"))
        }
        let dir = isolated_dir("sync_failure");
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, ORIGINAL).unwrap();
        let err = new_baseline()
            .write_with(
                &path,
                &names(&["tmp0"]),
                &write_and_sync,
                &rename_path,
                &failing_sync,
            )
            .unwrap_err();
        assert!(err.contains("was replaced"), "{err}");
        // Replacement really did occur: the new baseline is in place.
        assert_ne!(fs::read(&path).unwrap(), ORIGINAL);
        assert!(Baseline::load(&path).unwrap().is_some());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn permission_mode_of_replaced_baseline_is_kept() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = isolated_dir("permissions");
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, ORIGINAL).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        new_baseline().write(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn documentation_states_the_residual_race() {
        let docs: String = include_str!("../docs/SUPPRESSION-BASELINE.md")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(docs.contains("not race-free"), "docs must state the race");
        assert!(docs.contains("already replaced"));
        assert!(!docs.contains("can never overwrite"));
    }
    #[test]
    fn load_permission_denied_and_not_a_directory_are_errors() {
        let dir = isolated_dir("load_errors");
        let path = dir.join(BASELINE_FILENAME);
        fs::write(&path, ORIGINAL).unwrap();
        // Injected stat: proves the branch even when running as root.
        let denied = |_: &Path| Err(io::Error::new(io::ErrorKind::PermissionDenied, "injected"));
        assert!(Baseline::load_with(&path, &denied).is_err());
        assert_eq!(fs::read(&path).unwrap(), ORIGINAL);
        // Real NotADirectory: baseline path under a regular file.
        assert!(Baseline::load(&path.join("x.json")).is_err());
        // Genuine absence is still None; malformed stays an error.
        assert!(Baseline::load(&dir.join("absent.json")).unwrap().is_none());
        fs::write(&path, "{ not json").unwrap();
        assert!(Baseline::load(&path).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn baseline_temp_name_recognition_is_narrow() {
        for n in [
            ".upgrade-radar.baseline.json.tmp123",
            ".upgrade-radar.baseline.json.tmp123-1a2b-0-0",
            ".upgrade-radar.baseline.json.tmp9-0-42-31",
        ] {
            assert!(is_baseline_temp_name(n), "{n}");
        }
        for n in [
            "x.tmp",
            ".upgrade-radar.baseline.json.tmp",
            ".upgrade-radar.baseline.json.tmpabc",
            ".upgrade-radar.baseline.json.tmp123-zz-0-0",
            ".upgrade-radar.baseline.json.tmp123-1a-0-32",
            ".upgrade-radar.baseline.json.tmp123-1a-0",
            ".upgrade-radar.baseline.json.tmp123-1a-0-0-extra",
            ".upgrade-radar.baseline.json",
            "upgrade-radar.baseline.json.tmp123",
        ] {
            assert!(!is_baseline_temp_name(n), "{n}");
        }
        // Every name production generates is recognized.
        assert!(temp_candidate_names()
            .iter()
            .all(|n| is_baseline_temp_name(n)));
    }
}
