//! `.upgrade-radar.toml` — project config for suppression of acknowledged
//! findings.
//!
//! A project that adopts the tool as a CI gate needs a way to acknowledge
//! known findings instead of fixing every historical finding at once. The
//! config file lives at the scan root and is discovered automatically:
//!
//! ```toml
//! [suppress]
//! rules = ["SUR-1001"]            # suppress every finding of this rule
//! paths = ["src/legacy/**"]       # suppress findings in these files
//! ```
//!
//! Path patterns are matched against the finding's repo-relative path
//! (`file` in the report). `*` matches any run of characters except `/`,
//! `**` matches any run including `/` (a `**/` segment matches zero or more
//! complete directory segments, so `**/foo.rs` never matches `xfoo.rs`), and
//! a pattern ending in `/` matches
//! every file under that directory. A pattern without wildcards matches
//! exactly one path.
//!
//! Suppression is explicit and auditable: suppressed findings are not
//! silently dropped — they are listed in the report's `suppressed` array
//! with the reason (rule id or path pattern), and the text output prints a
//! suppressed count. Unknown rule ids, unknown fields, and malformed TOML
//! are hard errors (exit code 2) so a typo can never silently widen a
//! suppression.

use serde::Deserialize;
use std::fs;
use std::path::Path;

use crate::report::Finding;

/// Config file name, looked up in the scan root (or, for a single-file scan,
/// in that file's parent directory).
pub const CONFIG_FILENAME: &str = ".upgrade-radar.toml";

/// Parsed `.upgrade-radar.toml`.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub suppress: Suppress,
}

/// The `[suppress]` table: suppression by rule id and/or file path.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Suppress {
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
}

impl Config {
    /// Load the config for a scan root. Returns `Ok(None)` when no config
    /// file exists; `Err` with a helpful message on malformed content.
    pub fn load_from_root(root: &Path) -> Result<Option<Config>, String> {
        // Library convenience: classifies the root itself. The CLI uses
        // its snapshot plus `load_from_directory`, so a root that changed
        // type cannot redirect config discovery to another directory.
        let dir = if root.is_file() {
            match root.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            }
        } else {
            root
        };
        Self::load_from_directory(dir)
    }

    /// Load the config in exactly this directory; never re-classifies it.
    pub fn load_from_directory(dir: &Path) -> Result<Option<Config>, String> {
        let path = dir.join(CONFIG_FILENAME);
        // Fail closed: a symlinked config or one canonicalizing outside
        // the scan root is a hard error, never silently followed.
        let Ok(root_canon) = dir.canonicalize() else {
            return Ok(None);
        };
        let path = match crate::scan::validated_companion(&root_canon, &path) {
            Ok(Some(p)) => p,
            Ok(None) => return Ok(None),
            // An unreadable root is reported by the scan itself; a config
            // that cannot even be statted must not suppress that report.
            Err(why) if why.starts_with("cannot stat") => return Ok(None),
            Err(why) => {
                return Err(format!(
                    "{CONFIG_FILENAME} at {} refused: {why}",
                    path.display()
                ))
            }
        };
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {CONFIG_FILENAME} at {}: {e}", path.display()))?;
        let config: Config = toml::from_str(&text)
            .map_err(|e| format!("invalid {CONFIG_FILENAME} at {}: {e}", path.display()))?;
        Ok(Some(config))
    }

    /// Validate rule ids against the registry and path patterns for sanity.
    /// `known_rules` is the list of rule ids the scanner knows (e.g.
    /// `SUR-1001`); anything else is a typo worth failing on, not a
    /// silent no-op.
    pub fn validate(&self, known_rules: &[String]) -> Result<(), String> {
        for rule in &self.suppress.rules {
            if !known_rules.iter().any(|k| k == rule) {
                return Err(format!(
                    "unknown rule id {rule:?} in [{CONFIG_FILENAME}] [suppress].rules \
                     (known rules: {})",
                    known_rules.join(", ")
                ));
            }
        }
        if self.suppress.paths.len() > MAX_GLOB_PATTERNS {
            return Err(format!(
                "more than {MAX_GLOB_PATTERNS} path patterns in [{CONFIG_FILENAME}] [suppress].paths"
            ));
        }
        for pattern in &self.suppress.paths {
            if pattern.len() > MAX_GLOB_PATTERN_BYTES {
                return Err(format!(
                    "path pattern exceeds {MAX_GLOB_PATTERN_BYTES} bytes in [{CONFIG_FILENAME}] [suppress].paths"
                ));
            }
            if pattern.is_empty() {
                return Err(format!(
                    "empty path pattern in [{CONFIG_FILENAME}] [suppress].paths"
                ));
            }
            if pattern.split('/').any(|seg| seg == "..") {
                return Err(format!(
                    "path pattern {pattern:?} in [{CONFIG_FILENAME}] [suppress].paths \
                     must not contain `..` (patterns match repo-relative paths)"
                ));
            }
        }
        Ok(())
    }

    /// If `finding` is suppressed by this config, return the human-readable
    /// reason (rule id or path pattern); otherwise `None`.
    pub fn suppression_reason(&self, finding: &Finding) -> Option<String> {
        if self.suppress.rules.iter().any(|r| r == &finding.rule_id) {
            return Some(format!("config: rule {}", finding.rule_id));
        }
        for pattern in &self.suppress.paths {
            if path_matches(pattern, &finding.file) {
                return Some(format!("config: path {pattern}"));
            }
        }
        None
    }
}

/// Match a repo-relative path against a suppression pattern.
///
/// - `*` matches any run of characters except `/`
/// - `**` matches any run of characters including `/`; as a whole segment,
///   `**/` matches zero or more complete directory segments
/// - a pattern ending in `/` matches every path under that directory
/// - anything else must match the whole path exactly
pub fn path_matches(pattern: &str, path: &str) -> bool {
    if let Some(dir) = pattern.strip_suffix('/') {
        // Directory boundary: `src/legacy/` must not match `src/legacy2/...`.
        return path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'));
    }
    glob_match(pattern.as_bytes(), path.as_bytes())
}

/// Hard limits for untrusted glob patterns (`.gitignore`, config paths).
pub(crate) const MAX_GLOB_PATTERN_BYTES: usize = 512;
pub(crate) const MAX_GLOB_PATTERNS: usize = 1000;

#[derive(Clone, Copy)]
enum GlobToken {
    Byte(u8),
    /// `*`: any run except `/`.
    Star,
    /// `**`: any run including `/`.
    GlobStar,
    /// `**/` as a whole segment: zero or more complete directory segments.
    GlobStarSlash,
}

fn glob_tokens(pattern: &[u8]) -> Vec<GlobToken> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < pattern.len() {
        // `**/` is only the zero-or-more-directories token when the `**`
        // starts a segment; mid-segment (`a**/b`) the slash stays literal.
        if pattern[i..].starts_with(b"**/") && (i == 0 || pattern[i - 1] == b'/') {
            out.push(GlobToken::GlobStarSlash);
            i += 3;
        } else if pattern[i..].starts_with(b"**") {
            out.push(GlobToken::GlobStar);
            i += 2;
        } else if pattern[i] == b'*' {
            out.push(GlobToken::Star);
            i += 1;
        } else {
            out.push(GlobToken::Byte(pattern[i]));
            i += 1;
        }
    }
    out
}

fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    glob_match_counted(pattern, text).0
}

/// Dynamic-programming glob matcher. Work is deterministic and bounded:
/// exactly `(tokens + 1) * (text_len + 1)` cells are visited, each in O(1),
/// so adversarial patterns such as `*a*a*...*b` cannot cause exponential
/// backtracking. Returns the cell count so tests can assert the bound
/// directly instead of relying on a timeout. Oversized patterns match
/// nothing (fail closed, never match-all); callers that accept user
/// patterns reject them earlier with a clear error.
fn glob_match_counted(pattern: &[u8], text: &[u8]) -> (bool, usize) {
    if pattern.len() > MAX_GLOB_PATTERN_BYTES {
        return (false, 0);
    }
    let tokens = glob_tokens(pattern);
    let n = text.len();
    let mut dp = vec![vec![false; n + 1]; tokens.len() + 1];
    dp[0][0] = true;
    let mut cells = 0usize;
    for t in 0..=tokens.len() {
        for i in 0..=n {
            cells += 1;
            if !dp[t][i] || t == tokens.len() {
                continue;
            }
            match tokens[t] {
                GlobToken::Byte(b) => {
                    if i < n && text[i] == b {
                        dp[t + 1][i + 1] = true;
                    }
                }
                GlobToken::Star => {
                    dp[t + 1][i] = true;
                    if i < n && text[i] != b'/' {
                        dp[t][i + 1] = true;
                    }
                }
                GlobToken::GlobStar => {
                    dp[t + 1][i] = true;
                    if i < n {
                        dp[t][i + 1] = true;
                    }
                }
                GlobToken::GlobStarSlash => {
                    // Exit only on a segment boundary: the start of the
                    // path, or just after a `/` (the entry position of a
                    // mid-pattern `**/` is itself just after the literal
                    // `/` before it, so zero directories still works).
                    // Exiting anywhere let `**/foo.rs` consume the `x` of
                    // `xfoo.rs` and then skip the slash.
                    if i == 0 || text[i - 1] == b'/' {
                        dp[t + 1][i] = true;
                    }
                    if i < n {
                        dp[t][i + 1] = true;
                    }
                }
            }
        }
    }
    (dp[tokens.len()][n], cells)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Confidence, Kind, Severity};

    fn finding(rule_id: &str, file: &str) -> Finding {
        Finding::new(
            rule_id,
            "t",
            Severity::Medium,
            Confidence::High,
            Kind::Static,
            file,
        )
    }

    fn known_rules() -> Vec<String> {
        vec!["SUR-1001".to_string(), "SUR-1002".to_string()]
    }

    #[test]
    fn parses_rules_and_paths() {
        let cfg: Config =
            toml::from_str("[suppress]\nrules = [\"SUR-1001\"]\npaths = [\"src/legacy/**\"]\n")
                .unwrap();
        assert_eq!(cfg.suppress.rules, vec!["SUR-1001"]);
        assert_eq!(cfg.suppress.paths, vec!["src/legacy/**"]);
    }

    #[test]
    fn empty_config_is_valid() {
        let cfg: Config = toml::from_str("").unwrap();
        assert!(cfg.suppress.rules.is_empty());
        assert!(cfg.suppress.paths.is_empty());
    }

    #[test]
    fn unknown_field_is_rejected() {
        let err = toml::from_str::<Config>("[supress]\nrules = []\n").unwrap_err();
        assert!(err.to_string().contains("supress"), "{err}");
    }

    #[test]
    fn unknown_rule_id_is_rejected() {
        let cfg: Config = toml::from_str("[suppress]\nrules = [\"SUR-9999\"]\n").unwrap();
        let err = cfg.validate(&known_rules()).unwrap_err();
        assert!(err.contains("SUR-9999"), "{err}");
        assert!(err.contains("SUR-1001"), "{err}");
    }

    #[test]
    fn malformed_rule_id_is_rejected() {
        let cfg: Config = toml::from_str("[suppress]\nrules = [\"1001\"]\n").unwrap();
        assert!(cfg.validate(&known_rules()).is_err());
    }

    #[test]
    fn dotdot_path_is_rejected() {
        let cfg: Config = toml::from_str("[suppress]\npaths = [\"../escape/**\"]\n").unwrap();
        let err = cfg.validate(&known_rules()).unwrap_err();
        assert!(err.contains(".."), "{err}");
    }

    #[test]
    fn suppression_reason_prefers_rule_then_path() {
        let cfg: Config =
            toml::from_str("[suppress]\nrules = [\"SUR-1001\"]\npaths = [\"src/**\"]\n").unwrap();
        assert_eq!(
            cfg.suppression_reason(&finding("SUR-1001", "src/a.rs")),
            Some("config: rule SUR-1001".to_string())
        );
        assert_eq!(
            cfg.suppression_reason(&finding("SUR-1002", "src/a.rs")),
            Some("config: path src/**".to_string())
        );
        assert_eq!(
            cfg.suppression_reason(&finding("SUR-1002", "lib/b.rs")),
            None
        );
    }

    #[test]
    fn path_matcher_cases() {
        assert!(path_matches("src/a.rs", "src/a.rs"));
        assert!(!path_matches("src/a.rs", "src/b.rs"));
        assert!(path_matches("src/**", "src/deep/nested/a.rs"));
        assert!(path_matches("src/*.rs", "src/a.rs"));
        assert!(!path_matches("src/*.rs", "src/deep/a.rs"));
        assert!(path_matches("**/a.rs", "deep/nested/a.rs"));
        assert!(path_matches("**/a.rs", "a.rs"));
        assert!(path_matches("src/", "src/deep/a.rs"));
        assert!(!path_matches("src/", "lib/a.rs"));
        assert!(path_matches("*.toml", "Cargo.toml"));
        assert!(!path_matches("*.toml", "sub/Cargo.toml"));
    }

    #[test]
    fn directory_prefix_respects_boundary() {
        assert!(path_matches("src/legacy/", "src/legacy/a.rs"));
        assert!(!path_matches("src/legacy/", "src/legacy2/a.rs"));
        assert!(!path_matches("src/legacy/", "src/legacy"));
    }

    #[test]
    fn glob_adversarial_work_is_deterministically_bounded() {
        // Review probe: recursive matcher timed out >10s on this shape.
        let pattern = format!("{}*b", "*a".repeat(20));
        let text = "a".repeat(60);
        let (matched, cells) = glob_match_counted(pattern.as_bytes(), text.as_bytes());
        assert!(!matched);
        // Exact bound, not a timeout: (tokens + 1) * (text + 1) cells.
        let tokens = glob_tokens(pattern.as_bytes()).len();
        assert_eq!(cells, (tokens + 1) * (text.len() + 1));
        assert!(cells <= (MAX_GLOB_PATTERN_BYTES + 1) * (text.len() + 1));
        // Positive adversarial shape still matches.
        assert!(glob_match(
            pattern.as_bytes(),
            format!("{text}b").as_bytes()
        ));
    }

    #[test]
    fn glob_semantics_preserved_and_oversized_matches_nothing() {
        assert!(path_matches("**/a.rs", "a.rs"));
        assert!(path_matches("a/**/b", "a/b"));
        assert!(path_matches("a/**/b", "a/x/y/b"));
        assert!(path_matches("src/**", "src/"));
        assert!(!path_matches("*.rs", "a/b.rs"));
        assert!(path_matches("a?c", "a?c")); // unsupported syntax is literal
        assert!(!path_matches("a?c", "abc"));
        let huge = "*".repeat(MAX_GLOB_PATTERN_BYTES + 1);
        assert!(!path_matches(&huge, "anything.rs"));
    }

    #[test]
    fn globstar_slash_respects_segment_boundaries() {
        // P1 regression: `**/foo.rs` also ignored/suppressed `xfoo.rs`,
        // because the token could consume `x` and then skip its slash.
        assert!(path_matches("**/foo.rs", "foo.rs"));
        assert!(path_matches("**/foo.rs", "dir/foo.rs"));
        assert!(path_matches("**/foo.rs", "a/b/c/foo.rs"));
        assert!(!path_matches("**/foo.rs", "xfoo.rs"));
        assert!(!path_matches("**/foo.rs", "dir/xfoo.rs"));
        assert!(!path_matches("**/foo.rs", "a/b/xfoo.rs"));
        assert!(!path_matches("**/foo.rs", "foo.rs.bak"));
        assert!(!path_matches("**/foo.rs", "dirfoo.rs"));
        // Mid-pattern segment: zero, one, and many directories, but the
        // following segment must still start on a boundary.
        assert!(path_matches("a/**/b.rs", "a/b.rs"));
        assert!(path_matches("a/**/b.rs", "a/x/b.rs"));
        assert!(path_matches("a/**/b.rs", "a/x/y/b.rs"));
        assert!(!path_matches("a/**/b.rs", "a/xb.rs"));
        assert!(!path_matches("a/**/b.rs", "a/x/yb.rs"));
        assert!(!path_matches("a/**/b.rs", "xa/b.rs"));
        // Repeated globstar segments keep the same boundary rule.
        assert!(path_matches("**/**/foo.rs", "foo.rs"));
        assert!(path_matches("**/**/foo.rs", "a/b/foo.rs"));
        assert!(!path_matches("**/**/foo.rs", "a/xfoo.rs"));
        // Leading separator (paths are normally repo-relative, but the
        // matcher must not widen on an absolute-looking path either).
        assert!(path_matches("**/foo.rs", "/foo.rs"));
        assert!(path_matches("**/foo.rs", "/dir/foo.rs"));
        assert!(!path_matches("**/foo.rs", "/xfoo.rs"));
        assert!(!path_matches("/**/foo.rs", "dir/foo.rs"));
        assert!(path_matches("/**/foo.rs", "/dir/foo.rs"));
        // Mid-segment `**` keeps its literal slash: no zero-directory skip.
        assert!(path_matches("a**/b.rs", "a/b.rs"));
        assert!(path_matches("a**/b.rs", "ax/y/b.rs"));
        assert!(!path_matches("a**/b.rs", "ab.rs"));
        assert!(!path_matches("a**/b.rs", "axb.rs"));
        // Without a slash, `**` is still documented as any run.
        assert!(path_matches("**foo.rs", "xfoo.rs"));
        assert!(path_matches("src/**", "src/xfoo.rs"));
        assert!(!path_matches("src/**", "srcx/foo.rs"));
    }

    #[test]
    fn suppression_globstar_does_not_widen_to_sibling_name() {
        let cfg: Config = toml::from_str("[suppress]\npaths = [\"**/foo.rs\"]\n").unwrap();
        assert_eq!(
            cfg.suppression_reason(&finding("SUR-1002", "dir/foo.rs")),
            Some("config: path **/foo.rs".to_string())
        );
        assert_eq!(
            cfg.suppression_reason(&finding("SUR-1002", "xfoo.rs")),
            None
        );
        assert_eq!(
            cfg.suppression_reason(&finding("SUR-1002", "dir/xfoo.rs")),
            None
        );
    }

    #[test]
    fn config_glob_limits_are_clear_errors() {
        let mut cfg = Config::default();
        cfg.suppress.paths = vec!["*".repeat(MAX_GLOB_PATTERN_BYTES + 1)];
        assert!(cfg.validate(&known_rules()).unwrap_err().contains("bytes"));
        cfg.suppress.paths = (0..=MAX_GLOB_PATTERNS).map(|i| format!("f{i}")).collect();
        assert!(cfg
            .validate(&known_rules())
            .unwrap_err()
            .contains("patterns"));
    }
}
