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
//! `**` matches any run including `/`, and a pattern ending in `/` matches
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
        let dir = if root.is_file() {
            root.parent().unwrap_or(Path::new("."))
        } else {
            root
        };
        let path = dir.join(CONFIG_FILENAME);
        let Ok(text) = fs::read_to_string(&path) else {
            return Ok(None);
        };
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
        for pattern in &self.suppress.paths {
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
/// - `**` matches any run of characters including `/`
/// - a pattern ending in `/` matches every path under that directory
/// - anything else must match the whole path exactly
pub fn path_matches(pattern: &str, path: &str) -> bool {
    if let Some(dir) = pattern.strip_suffix('/') {
        return path.starts_with(dir);
    }
    glob_match(pattern.as_bytes(), path.as_bytes())
}

fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    // Recursive matcher; patterns are short config values, so the
    // exponential worst case is not a concern here.
    if pattern.is_empty() {
        return text.is_empty();
    }
    if pattern.len() >= 2 && pattern[0] == b'*' && pattern[1] == b'*' {
        // `**` matches any run, including `/`. When followed by `/`, the
        // slash may also match zero directories, so `**/a.rs` matches `a.rs`.
        let rest = &pattern[2..];
        for i in 0..=text.len() {
            if glob_match(rest, &text[i..]) {
                return true;
            }
            if rest.first() == Some(&b'/') && glob_match(&rest[1..], &text[i..]) {
                return true;
            }
        }
        return false;
    }
    if pattern[0] == b'*' {
        // Single `*`: any run except `/`.
        for i in 0..=text.len() {
            if text[..i].contains(&b'/') {
                break;
            }
            if glob_match(&pattern[1..], &text[i..]) {
                return true;
            }
        }
        return false;
    }
    if text.is_empty() || pattern[0] != text[0] {
        return false;
    }
    glob_match(&pattern[1..], &text[1..])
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
}
