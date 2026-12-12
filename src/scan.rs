//! Directory walking and per-file context construction.

use std::cell::RefCell;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::report::SkippedFile;

/// A text file handed to every rule, with a repo-relative path, its raw content,
/// and pre-split lines (1-indexed when enumerated). `abs_path` is the canonical
/// on-disk path (when known) so file-anchored rules can consult sibling files
/// such as a `Cargo.lock`; it is `None` for synthetic in-memory contexts.
#[derive(Debug)]
pub struct FileCtx {
    pub rel_path: String,
    pub content: String,
    pub lines: Vec<String>,
    pub abs_path: Option<PathBuf>,
    /// Canonical scan root this file was discovered under, when known.
    /// File-anchored rules must never consult files outside it (a lockfile
    /// in an unrelated parent project is not evidence about this scan).
    pub scan_root: Option<PathBuf>,
    /// Explicit companion-file refusals (symlink / outside root /
    /// canonicalization failure), surfaced as report notices by the caller.
    companion_notices: RefCell<Vec<String>>,
    /// Structured outcome of every companion consulted for this file.
    /// Baseline refresh uses this, never the human-readable notices.
    companion_outcomes: RefCell<Vec<CompanionOutcome>>,
    /// This file could not be assessed completely (unparseable manifest
    /// or malformed structured companion), so baseline refresh must
    /// preserve its old entries.
    baseline_protected: RefCell<bool>,
    /// Malformed/wrong-shape dispatched manifest: assessment incomplete.
    assessment_errors: RefCell<Vec<String>>,
    /// A consulted companion failed; no other companion may then be
    /// trusted as resolution for this file (no stale fallback).
    companion_failed: RefCell<bool>,
}

/// What happened when a rule consulted a companion file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompanionStatus {
    Read,
    Absent,
    /// Existing candidate skipped, unreadable, or rejected.
    Refused,
}

/// One structured companion consultation: the manifest being scanned,
/// the companion path consulted (scan-root-relative), and its outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionOutcome {
    pub manifest: String,
    pub companion: String,
    pub status: CompanionStatus,
}

impl FileCtx {
    /// Build a context from in-memory source; used by unit tests.
    pub fn from_source(rel_path: &str, content: &str) -> Self {
        Self {
            rel_path: rel_path.to_string(),
            content: content.to_string(),
            lines: content.lines().map(|l| l.to_string()).collect(),
            abs_path: None,
            scan_root: None,
            companion_notices: RefCell::new(Vec::new()),
            companion_outcomes: RefCell::new(Vec::new()),
            baseline_protected: RefCell::new(false),
            assessment_errors: RefCell::new(Vec::new()),
            companion_failed: RefCell::new(false),
        }
    }

    /// Coarse file classification shared by every rule. Code rules
    /// (SUR-1001/1003/1004/1005/1006) run only on source code: prose,
    /// Markdown, text/JSON/YAML data and generated reports are never
    /// evidence of a code defect. Dependency rules dispatch on exact
    /// manifest/lockfile names instead.
    pub fn is_code(&self) -> bool {
        let name = self.rel_path.rsplit('/').next().unwrap_or("");
        let ext = name.rsplit_once('.').map(|(_, e)| e.to_lowercase());
        matches!(
            ext.as_deref(),
            Some(
                "rs" | "js"
                    | "jsx"
                    | "ts"
                    | "tsx"
                    | "mjs"
                    | "cjs"
                    | "mts"
                    | "cts"
                    | "go"
                    | "py"
                    | "ex"
                    | "exs"
                    | "erl"
                    | "java"
                    | "kt"
                    | "kts"
                    | "scala"
                    | "c"
                    | "h"
                    | "cc"
                    | "cpp"
                    | "cxx"
                    | "hpp"
                    | "cs"
                    | "php"
                    | "rb"
                    | "swift"
                    | "sol"
                    | "move"
                    | "zig"
                    | "nim"
                    | "hs"
                    | "ml"
                    | "clj"
                    | "lua"
                    | "sh"
                    | "bash"
                    | "pl"
                    | "r"
                    | "jl"
                    | "dart"
                    | "vue"
                    | "svelte"
            )
        )
    }

    /// Test / mock / fixture code. Findings here are real text but not
    /// production evidence, so the scan loop downgrades code-rule findings
    /// in such files to Low/manual-review instead of asserting a defect.
    pub fn is_test_like(&self) -> bool {
        let lower = self.rel_path.to_lowercase();
        let name = lower.rsplit('/').next().unwrap_or("");
        lower.split('/').any(|c| {
            matches!(
                c,
                "tests"
                    | "test"
                    | "__tests__"
                    | "mocks"
                    | "__mocks__"
                    | "fixtures"
                    | "testdata"
                    | "spec"
                    | "specs"
                    | "e2e"
            )
        }) || name.contains("_test.")
            || name.contains(".test.")
            || name.contains("_spec.")
            || name.contains(".spec.")
            || name.starts_with("test_")
            || name.starts_with("mock_")
    }

    /// Lines with comments blanked out (same line count and columns as the
    /// raw source). String/char literal contents are preserved, and comment
    /// markers inside literals are not treated as comments.
    pub fn code_lines(&self) -> Vec<String> {
        strip_comments(&self.content, hash_comments(&self.rel_path), self.is_rust())
            .lines()
            .map(|l| l.to_string())
            .collect()
    }

    pub(crate) fn is_rust(&self) -> bool {
        self.rel_path.to_lowercase().ends_with(".rs")
    }

    fn from_path(root: &Path, path: &Path) -> Result<Self, SkippedFile> {
        let rel = rel_string(root, path);
        let skipped = |reason: &str| SkippedFile {
            file: rel.clone(),
            reason: reason.to_string(),
        };
        // Fail closed: both root and file must canonicalize, the file must
        // not be a symlink, and its canonical path must stay in the root.
        // Lexical prefix checks alone do not stop symlink escape.
        let root_canon = root.canonicalize().map_err(|_| skipped("unreadable"))?;
        let meta = fs::symlink_metadata(path).map_err(|_| skipped("unreadable"))?;
        if meta.file_type().is_symlink() {
            return Err(skipped("symlink"));
        }
        if !meta.is_file() {
            return Err(skipped("unreadable"));
        }
        let abs = path.canonicalize().map_err(|_| skipped("unreadable"))?;
        if !abs.starts_with(&root_canon) {
            return Err(skipped("unreadable"));
        }
        let bytes = fs::read(&abs).map_err(|_| skipped("unreadable"))?;
        if is_binary(&bytes) {
            return Err(skipped("binary"));
        }
        let content = String::from_utf8(bytes).map_err(|_| skipped("non-utf8"))?;
        let lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
        Ok(Self {
            rel_path: rel,
            content,
            lines,
            abs_path: Some(abs),
            scan_root: Some(root_canon),
            companion_notices: RefCell::new(Vec::new()),
            companion_outcomes: RefCell::new(Vec::new()),
            baseline_protected: RefCell::new(false),
            assessment_errors: RefCell::new(Vec::new()),
            companion_failed: RefCell::new(false),
        })
    }

    /// Read a companion file (lockfile / workspace manifest) only if it is
    /// a regular, non-symlink file whose canonical path is inside the
    /// canonical scan root. Absent files are `None`; every refusal of an
    /// existing candidate is recorded as an explicit notice. Contents of
    /// files outside the scan root are never read.
    pub(crate) fn read_companion(&self, candidate: &Path) -> Option<String> {
        let root = self.scan_root.as_deref()?;
        let (status, text) = match validated_companion(root, candidate) {
            Ok(Some(path)) => match fs::read_to_string(&path) {
                Ok(text) => (CompanionStatus::Read, Some(text)),
                Err(e) => {
                    self.mark_companion_error(&format!(
                        "companion file {} could not be read ({e})",
                        candidate.display()
                    ));
                    (CompanionStatus::Refused, None)
                }
            },
            Ok(None) => (CompanionStatus::Absent, None),
            Err(why) => {
                self.mark_companion_error(&format!(
                    "companion file {} refused: {why}",
                    candidate.display()
                ));
                (CompanionStatus::Refused, None)
            }
        };
        let outcome = CompanionOutcome {
            manifest: self.rel_path.clone(),
            companion: rel_string(root, candidate),
            status,
        };
        let mut outcomes = self.companion_outcomes.borrow_mut();
        if !outcomes.contains(&outcome) {
            outcomes.push(outcome);
        }
        text
    }

    pub(crate) fn companion_notices(&self) -> Vec<String> {
        self.companion_notices.borrow().clone()
    }

    pub(crate) fn companion_outcomes(&self) -> Vec<CompanionOutcome> {
        self.companion_outcomes.borrow().clone()
    }

    pub(crate) fn mark_baseline_protected(&self) {
        *self.baseline_protected.borrow_mut() = true;
    }
    pub(crate) fn baseline_protected(&self) -> bool {
        *self.baseline_protected.borrow()
    }
    /// A dispatched structured manifest could not be fully assessed.
    /// Protects the baseline and becomes a report error (CLI exit 2);
    /// detection of whatever is readable continues regardless.
    pub(crate) fn mark_assessment_error(&self, why: &str) {
        self.mark_baseline_protected();
        let msg = format!(
            "{} is malformed or wrong-shape ({why}); its assessment is incomplete",
            self.rel_path
        );
        let mut v = self.assessment_errors.borrow_mut();
        if !v.contains(&msg) {
            v.push(msg);
        }
    }
    /// A relevant declaration is present but in a form the scanner does
    /// not model (unsupported constraint/specifier, unintelligible SDK
    /// declaration). Protects the baseline and becomes a report error
    /// (CLI exit 2): never a silent skip and never presented as clean.
    pub(crate) fn mark_unsupported_error(&self, why: &str) {
        self.mark_baseline_protected();
        let msg = format!("{}: {why}; its assessment is incomplete", self.rel_path);
        let mut v = self.assessment_errors.borrow_mut();
        if !v.contains(&msg) {
            v.push(msg);
        }
    }
    /// A consulted companion was refused, malformed, or wrong-shape.
    /// Protects the baseline and errors the report: a result that may
    /// depend on it is never presented as clean. Genuinely absent
    /// (NotFound) companions never reach here.
    pub(crate) fn mark_companion_error(&self, msg: &str) {
        *self.companion_failed.borrow_mut() = true;
        self.mark_baseline_protected();
        let msg = format!("{msg}; assessment of {} is incomplete", self.rel_path);
        let mut v = self.assessment_errors.borrow_mut();
        if !v.contains(&msg) {
            v.push(msg);
        }
    }
    pub(crate) fn companion_failed(&self) -> bool {
        *self.companion_failed.borrow()
    }
    pub(crate) fn assessment_errors(&self) -> Vec<String> {
        self.assessment_errors.borrow().clone()
    }

    /// Evidence that a directory scan has a valid project scope a
    /// baseline may be refreshed from: non-empty source code a code rule
    /// runs on, or an exact manifest name SUR-1002 dispatches on
    /// (`deno.lock` included). Evidence-only lockfiles never establish
    /// scope alone: an unconsulted lockfile proves no project was assessed. README/LICENSE/notes/reports/generic or
    /// empty text never establish scope alone.
    pub fn is_scope_file(&self) -> bool {
        if self.content.trim().is_empty() {
            return false;
        }
        if self.is_code() {
            return true;
        }
        matches!(
            self.rel_path.rsplit('/').next().unwrap_or(""),
            "Cargo.toml"
                | "package.json"
                | "deno.lock"
                | "pyproject.toml"
                | "requirements.txt"
                | "go.mod"
        )
    }
}

/// Validate a companion candidate against an already-canonical scan root.
/// `Ok(None)` = absent; `Err` = existing candidate refused (symlink,
/// non-regular, canonicalization failure, or canonical path outside root).
pub(crate) fn validated_companion(
    root_canon: &Path,
    candidate: &Path,
) -> Result<Option<PathBuf>, String> {
    let meta = match fs::symlink_metadata(candidate) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat ({e})")),
    };
    if meta.file_type().is_symlink() {
        return Err("symlinks are not followed for companion files".to_string());
    }
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    let canon = candidate
        .canonicalize()
        .map_err(|e| format!("canonicalization failed ({e})"))?;
    if !canon.starts_with(root_canon) {
        return Err("canonical path is outside the scan root".to_string());
    }
    Ok(Some(canon))
}

/// Recursively collect files under `root`, skipping VCS/build directories,
/// tool-owned files, and paths matched by `.gitignore` (root and nested;
/// see `IgnoreRule` for the supported subset). Symlinks are not followed.
pub fn collect_files(root: &Path) -> Vec<PathBuf> {
    collect_inner(root).0
}

/// The fourth element is whether scan scope could not be established
/// completely (a `.gitignore` rejected/refused/unreadable, or a directory
/// entry error). Baseline refresh refuses such a scope; ordinary skipped
/// files are reported separately and do not set it.
fn collect_inner(root: &Path) -> (Vec<PathBuf>, Vec<SkippedFile>, Vec<String>, bool) {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let mut notices = Vec::new();
    let mut scope_incomplete = false;
    // Fail closed if the root itself cannot be canonicalized (missing,
    // dangling symlink): nothing is read, the root is reported skipped.
    let root_canon = match root.canonicalize() {
        Ok(r) => r,
        Err(_) => {
            return (
                out,
                vec![SkippedFile {
                    file: ".".to_string(),
                    reason: "unreadable".to_string(),
                }],
                vec![format!(
                    "scan root {} could not be canonicalized; nothing was scanned",
                    root.display()
                )],
                true,
            );
        }
    };
    // Stack of (directory, ignore rules in force for that directory).
    let mut stack: Vec<(PathBuf, Vec<IgnoreRule>)> = vec![(root.to_path_buf(), Vec::new())];
    while let Some((dir, mut rules)) = stack.pop() {
        // `.gitignore` is an untrusted companion file: never follow a
        // symlink or read outside the root, and reject oversized files
        // explicitly instead of applying them partially.
        match validated_companion(&root_canon, &dir.join(".gitignore")) {
            Ok(Some(gi)) => match fs::read_to_string(&gi) {
                Ok(text) => {
                    let base = rel_string(root, &dir);
                    let base = if base == "." { String::new() } else { base };
                    match parse_gitignore(&base, &text) {
                        Ok(r) => rules.extend(r),
                        Err(e) => {
                            scope_incomplete = true;
                            notices.push(format!(
                                ".gitignore in {} rejected ({e}); no patterns from it were applied",
                                dir.display()
                            ))
                        }
                    }
                }
                Err(e) => {
                    scope_incomplete = true;
                    notices.push(format!(
                        ".gitignore in {} could not be read ({e}); ignored",
                        dir.display()
                    ))
                }
            },
            Ok(None) => {}
            Err(why) => {
                scope_incomplete = true;
                notices.push(format!(".gitignore in {} refused: {why}", dir.display()))
            }
        }
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                // Cannot enumerate a directory: scope is unknown, not a
                // known skipped file. Incomplete scan (error, exit 2).
                scope_incomplete = true;
                notices.push(format!(
                    "directory {} could not be listed ({e}); scan scope is incomplete",
                    dir.display()
                ));
                skipped.push(SkippedFile {
                    file: rel_string(root, &dir),
                    reason: "unreadable".to_string(),
                });
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    scope_incomplete = true;
                    notices.push(format!(
                        "a directory entry in {} could not be read ({e}); scan scope is incomplete",
                        dir.display()
                    ));
                    continue;
                }
            };
            let path = entry.path();
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) => {
                    scope_incomplete = true;
                    notices.push(format!(
                        "file type of {} could not be read ({e}); scan scope is incomplete",
                        path.display()
                    ));
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().to_string();
            let rel = rel_string(root, &path);
            if ft.is_symlink() {
                skipped.push(SkippedFile {
                    file: rel,
                    reason: "symlink".to_string(),
                });
            } else if ft.is_dir() {
                if is_skipped_dir(&name) || is_ignored(&rules, &rel, true) {
                    continue;
                }
                stack.push((path, rules.clone()));
            } else if ft.is_file() {
                // The tool's own files must never be scanned: the baseline
                // file embeds finding snippets, which the rules would flag
                // again as new findings on the next run (#16).
                if is_skipped_file(&name) || is_ignored(&rules, &rel, false) {
                    continue;
                }
                out.push(path);
            } else {
                // FIFO / socket / device: never opened (a FIFO read could
                // block forever), reported explicitly.
                skipped.push(SkippedFile {
                    file: rel,
                    reason: "unreadable".to_string(),
                });
            }
        }
    }
    out.sort();
    (out, skipped, notices, scope_incomplete)
}

fn rel_string(root: &Path, path: &Path) -> String {
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    // Root-level entries (unreadable root directory, FIFO root) are "."
    // rather than an empty string, which the report schema rejects.
    if rel.is_empty() {
        ".".to_string()
    } else {
        rel
    }
}

/// Walk `root` and build contexts, reporting every file that could not be
/// scanned (binary / non-UTF8 / unreadable / symlink) instead of dropping
/// it silently. Gitignored and build/VCS paths are excluded by design and
/// are not listed as skipped.
pub fn scan_tree(root: &Path) -> (Vec<FileCtx>, Vec<SkippedFile>) {
    let (contexts, skipped, _, _) = scan_tree_full(root);
    (contexts, skipped)
}

pub(crate) fn scan_tree_full(root: &Path) -> (Vec<FileCtx>, Vec<SkippedFile>, Vec<String>, bool) {
    let (paths, mut skipped, notices, scope_incomplete) = collect_inner(root);
    let mut contexts = Vec::new();
    for path in &paths {
        match FileCtx::from_path(root, path) {
            Ok(ctx) => contexts.push(ctx),
            Err(s) => skipped.push(s),
        }
    }
    skipped.sort_by(|a, b| a.file.cmp(&b.file));
    (contexts, skipped, notices, scope_incomplete)
}

/// Build a `FileCtx` for a discovered path, relative to `root`.
pub fn context_for(root: &Path, path: &Path) -> Option<FileCtx> {
    FileCtx::from_path(root, path).ok()
}

// ---------------------------------------------------------------------------
// .gitignore (bounded subset, no new dependency)
// ---------------------------------------------------------------------------

/// One `.gitignore` pattern. Supported: comments, `!` negation (last match
/// wins), trailing-`/` directory-only, leading-`/` or embedded-`/`
/// anchoring to the `.gitignore`'s directory, and `*` / `**` globs (via the
/// config matcher). Not supported: `?`, character classes, `\#`/`\!`
/// escapes, trailing-space rules, global/exclude files, and re-including a
/// file under an excluded directory (git itself cannot either).
#[derive(Clone)]
struct IgnoreRule {
    base: String,
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

/// Per-file `.gitignore` limits; exceeding either rejects the whole file
/// with a notice (never a silent partial apply, never match-all).
pub(crate) const MAX_GITIGNORE_PATTERNS: usize = 1000;

fn parse_gitignore(base: &str, text: &str) -> Result<Vec<IgnoreRule>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut p = line.trim();
        if p.is_empty() || p.starts_with('#') {
            continue;
        }
        let negated = p.starts_with('!');
        if negated {
            p = &p[1..];
        }
        let dir_only = p.ends_with('/');
        let p = p.trim_end_matches('/');
        let anchored = p.contains('/');
        let p = p.strip_prefix('/').unwrap_or(p);
        if p.is_empty() {
            continue;
        }
        if p.len() > crate::config::MAX_GLOB_PATTERN_BYTES {
            return Err(format!(
                "pattern exceeds {} bytes",
                crate::config::MAX_GLOB_PATTERN_BYTES
            ));
        }
        if out.len() >= MAX_GITIGNORE_PATTERNS {
            return Err(format!("more than {MAX_GITIGNORE_PATTERNS} patterns"));
        }
        out.push(IgnoreRule {
            base: base.to_string(),
            pattern: p.to_string(),
            negated,
            dir_only,
            anchored,
        });
    }
    Ok(out)
}

fn is_ignored(rules: &[IgnoreRule], rel: &str, is_dir: bool) -> bool {
    let mut ignored = false;
    for r in rules {
        if r.dir_only && !is_dir {
            continue;
        }
        let Some(rest) = (if r.base.is_empty() {
            Some(rel)
        } else {
            rel.strip_prefix(&format!("{}/", r.base))
        }) else {
            continue;
        };
        let matched = if r.anchored {
            crate::config::path_matches(&r.pattern, rest)
                || crate::config::path_matches(&format!("{}/**", r.pattern), rest)
        } else {
            rest.split('/')
                .any(|c| crate::config::path_matches(&r.pattern, c))
        };
        if matched {
            ignored = !r.negated;
        }
    }
    ignored
}

// ---------------------------------------------------------------------------
// Comment handling (shared by all code rules)
// ---------------------------------------------------------------------------

fn hash_comments(rel_path: &str) -> bool {
    let name = rel_path.rsplit('/').next().unwrap_or("");
    matches!(
        name.rsplit_once('.')
            .map(|(_, e)| e.to_lowercase())
            .as_deref(),
        Some("py" | "rb" | "ex" | "exs" | "sh" | "bash" | "pl" | "r" | "jl")
    )
}

/// True when the `'` at `i` plausibly opens a char literal (`'G'`, `'\n'`,
/// `'é'`) rather than a Rust lifetime (`'a`, `'static`).
fn opens_char_literal(b: &[u8], i: usize) -> bool {
    if i + 1 >= b.len() {
        return false;
    }
    if b[i + 1] == b'\\' {
        return b[i + 2..].iter().take(8).any(|c| *c == b'\'');
    }
    // One (possibly multibyte) character then the closing quote.
    let ch_len = match b[i + 1] {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    };
    b.get(i + 1 + ch_len) == Some(&b'\'')
}

/// Blank out comments, preserving newlines and byte columns. `//` and
/// `/* */` always; `#` line comments only for hash-comment languages (so
/// Rust attributes survive). Comment markers inside string/char/template
/// literals are preserved; raw strings and nested block comments are not
/// modelled.
pub(crate) fn strip_comments(s: &str, hash: bool, rust: bool) -> String {
    #[derive(PartialEq, Clone, Copy)]
    enum State {
        Normal,
        Lit(u8),
        Block,
        Line,
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut state = State::Normal;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match state {
            State::Normal => {
                if !hash && c == b'/' && b.get(i + 1) == Some(&b'/') {
                    state = State::Line;
                    out.extend_from_slice(b"  ");
                    i += 2;
                } else if !hash && c == b'/' && b.get(i + 1) == Some(&b'*') {
                    state = State::Block;
                    out.extend_from_slice(b"  ");
                    i += 2;
                } else if hash && c == b'#' {
                    state = State::Line;
                    out.push(b' ');
                    i += 1;
                } else if c == b'"'
                    || c == b'`'
                    || (c == b'\'' && (!rust || opens_char_literal(b, i)))
                {
                    // In Rust a `'` may be a lifetime; elsewhere it opens a
                    // string/char literal.
                    state = State::Lit(c);
                    out.push(c);
                    i += 1;
                } else {
                    out.push(c);
                    i += 1;
                }
            }
            State::Lit(quote) => {
                out.push(c);
                i += 1;
                if c == b'\\' && i < b.len() {
                    out.push(b[i]);
                    i += 1;
                } else if c == quote || (c == b'\n' && quote != b'`') {
                    state = State::Normal;
                }
            }
            State::Block => {
                if c == b'*' && b.get(i + 1) == Some(&b'/') {
                    state = State::Normal;
                    out.extend_from_slice(b"  ");
                    i += 2;
                } else {
                    out.push(if c == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
            }
            State::Line => {
                if c == b'\n' {
                    state = State::Normal;
                    out.push(b'\n');
                } else {
                    out.push(b' ');
                }
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Replace string/char literal contents with spaces (quotes kept), so words
/// or braces inside literals do not create context or nesting.
pub(crate) fn blank_strings(s: &str, rust: bool) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut lit: Option<u8> = None;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match lit {
            None => {
                if c == b'"' || c == b'`' || (c == b'\'' && (!rust || opens_char_literal(b, i))) {
                    lit = Some(c);
                }
                out.push(c);
                i += 1;
            }
            Some(quote) => {
                if c == b'\\' && i + 1 < b.len() {
                    out.extend_from_slice(b"  ");
                    i += 2;
                } else if c == quote {
                    lit = None;
                    out.push(c);
                    i += 1;
                } else {
                    out.push(if c == b'\n' { b'\n' } else { b' ' });
                    if c == b'\n' && quote != b'`' {
                        lit = None;
                    }
                    i += 1;
                }
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_skipped_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "node_modules" | ".venv" | "venv" | "dist" | "build" | ".hermes"
    )
}

/// Tool-owned files that are never scanned (see `collect_files`).
fn is_skipped_file(name: &str) -> bool {
    name == crate::baseline::BASELINE_FILENAME
        || name == crate::config::CONFIG_FILENAME
        || crate::baseline::is_baseline_temp_name(name)
}

/// A NUL byte in the first 8 KiB marks the file as binary and it is not scanned.
fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|b| *b == 0)
}

/// Read a file path into a `FileCtx` regardless of the discovery walk; used by
/// the CLI when a single file (not a directory) is passed. The scan root is
/// the file's parent directory, so lockfile lookup cannot escape it.
pub fn context_for_single(path: &Path) -> Result<FileCtx, SkippedFile> {
    // A bare filename has parent `Some("")`, not `None`; without this the
    // root canonicalization failed, the bound vanished, and lockfile
    // search climbed into parent directories. The scan root is exactly
    // the file's own directory: same-directory companions are allowed,
    // parent directories are never consulted.
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    FileCtx::from_path(parent, path)
}

/// Convenience: read raw bytes of a file, used nowhere critical but handy in tests.
pub fn read_to_string(path: &Path) -> Option<String> {
    let mut s = String::new();
    fs::File::open(path).ok()?.read_to_string(&mut s).ok()?;
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_source_splits_lines() {
        let ctx = FileCtx::from_source("a.rs", "one\ntwo\n");
        assert_eq!(ctx.lines.len(), 2);
        assert_eq!(ctx.lines[1], "two");
    }

    #[test]
    fn from_source_has_no_abs_path() {
        let ctx = FileCtx::from_source("a.rs", "hi\n");
        assert!(ctx.abs_path.is_none());
    }

    #[test]
    fn binary_detection() {
        assert!(is_binary(&[0x00, 0x01, 0x02]));
        assert!(!is_binary(b"plain text"));
    }

    #[test]
    fn skips_build_dirs() {
        assert!(is_skipped_dir("target"));
        assert!(is_skipped_dir(".git"));
        assert!(!is_skipped_dir("src"));
    }

    #[test]
    fn skips_tool_owned_files() {
        // #16: the baseline file embeds finding snippets; scanning it
        // would re-flag its own contents as new findings forever.
        assert!(is_skipped_file(".upgrade-radar.baseline.json"));
        assert!(is_skipped_file(".upgrade-radar.toml"));
        assert!(!is_skipped_file("Cargo.toml"));
    }

    #[test]
    fn classification_code_vs_prose_and_reports() {
        for f in ["src/a.rs", "a.ts", "a.go", "a.py"] {
            assert!(FileCtx::from_source(f, "").is_code(), "{f}");
        }
        for f in [
            "README.md",
            "report.json",
            "report.txt",
            "notes.txt",
            "a.yaml",
            "Cargo.toml",
            "package.json",
            "LICENSE",
        ] {
            assert!(!FileCtx::from_source(f, "").is_code(), "{f}");
        }
        assert!(FileCtx::from_source("src/__tests__/a.ts", "").is_test_like());
        assert!(FileCtx::from_source("pkg/a_test.go", "").is_test_like());
        assert!(!FileCtx::from_source("src/latest.rs", "").is_test_like());
    }

    #[test]
    fn code_lines_blank_comments_preserving_lines_and_strings() {
        let ctx = FileCtx::from_source(
            "a.rs",
            "let u = \"https://x\"; // ['G','M']\n/* block\nstill */ let y = 1;\nfn f<'a>(x: &'a str) {} // tail\n",
        );
        let lines = ctx.code_lines();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("https://x"));
        assert!(!lines[0].contains("'G'"));
        assert!(lines[2].contains("let y = 1;"));
        assert!(lines[3].contains("&'a str"));
        assert!(!lines[3].contains("tail"));
    }

    #[test]
    fn gitignore_subset_rules() {
        let rules = parse_gitignore(
            "",
            "ignored/\n*.gen.rs\n/root-only.rs\nbuild-out/**\n!keep.gen.rs\n# comment\n",
        )
        .unwrap();
        assert!(is_ignored(&rules, "ignored", true));
        assert!(is_ignored(&rules, "src/ignored", true));
        assert!(is_ignored(&rules, "src/x.gen.rs", false));
        assert!(!is_ignored(&rules, "src/keep.gen.rs", false));
        assert!(is_ignored(&rules, "root-only.rs", false));
        assert!(!is_ignored(&rules, "src/root-only.rs", false));
        assert!(is_ignored(&rules, "build-out/a/b.rs", false));
        assert!(!is_ignored(&rules, "src/main.rs", false));
        // Same matcher as config suppression: `**/foo.rs` must not
        // ignore the sibling name `xfoo.rs` at any depth.
        let globstar = parse_gitignore("", "**/foo.rs\n").unwrap();
        assert!(is_ignored(&globstar, "foo.rs", false));
        assert!(is_ignored(&globstar, "a/b/foo.rs", false));
        assert!(!is_ignored(&globstar, "xfoo.rs", false));
        assert!(!is_ignored(&globstar, "a/xfoo.rs", false));
        let nested = parse_gitignore("sub", "secret.rs\n").unwrap();
        assert!(is_ignored(&nested, "sub/secret.rs", false));
        assert!(!is_ignored(&nested, "other/secret.rs", false));
    }

    #[test]
    fn scan_tree_reports_binary_non_utf8_and_honours_gitignore() {
        let dir = std::env::temp_dir().join(format!("sur_scan_tree_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("ignored")).unwrap();
        fs::write(dir.join(".gitignore"), "ignored/\n").unwrap();
        fs::write(dir.join("ignored/a.rs"), "fn a() {}\n").unwrap();
        fs::write(dir.join("ok.rs"), "fn ok() {}\n").unwrap();
        fs::write(dir.join("bin.dat"), [0u8, 1, 2]).unwrap();
        fs::write(dir.join("bad.rs"), [0xffu8, 0xfe, b'a']).unwrap();
        let (contexts, skipped) = scan_tree(&dir);
        let names: Vec<&str> = contexts.iter().map(|c| c.rel_path.as_str()).collect();
        assert!(names.contains(&"ok.rs"), "{names:?}");
        assert!(!names.iter().any(|n| n.contains("ignored")), "{names:?}");
        assert!(
            skipped
                .iter()
                .any(|s| s.file == "bin.dat" && s.reason == "binary"),
            "{skipped:?}"
        );
        assert!(
            skipped
                .iter()
                .any(|s| s.file == "bad.rs" && s.reason == "non-utf8"),
            "{skipped:?}"
        );
        // Unreadable (missing) path is reported, not dropped.
        let err = FileCtx::from_path(&dir, &dir.join("nope.rs")).unwrap_err();
        assert_eq!(err.reason, "unreadable");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gitignore_limits_reject_whole_file() {
        assert!(
            parse_gitignore("", &"*".repeat(crate::config::MAX_GLOB_PATTERN_BYTES + 1)).is_err()
        );
        let many: String = (0..=MAX_GITIGNORE_PATTERNS)
            .map(|i| format!("f{i}\n"))
            .collect();
        assert!(parse_gitignore("", &many).is_err());
        assert!(parse_gitignore("", "ok/\n").is_ok());
    }

    #[test]
    fn root_level_rel_is_dot_not_empty() {
        assert_eq!(rel_string(Path::new("/x"), Path::new("/x")), ".");
    }
}
