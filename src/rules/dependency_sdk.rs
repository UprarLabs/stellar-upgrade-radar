//! SUR-1002 (non-Rust ecosystems): JS/TS, Python, Go, Elixir SDK readiness.
//!
//! Evidence policy:
//! - A finding is emitted only for a *detected* Stellar SDK dependency, and the
//!   readiness verdict is derived from a version that can be **proven**: a
//!   lockfile resolution is preferred; a manifest range alone is never treated
//!   as the resolved version.
//! - Readiness thresholds are the first releases whose *official* release notes
//!   state Protocol 30 (CAP-84/CAP-88) support. Where no such release exists
//!   (Python, Elixir) the status is `Unknown` — we never guess a minimum.
//! - This rule reports the SDK version, not application runtime/on-chain
//!   compatibility; application-level W-address handling is SUR-1001's scope.
//!
//! Lockfiles are read as evidence and findings are attributed to the manifest,
//! so a lockfile never double-reports with its manifest.

use std::path::Path;

use crate::report::{Confidence, Finding, Kind, Severity};
use crate::scan::FileCtx;

const JS_RELEASE: &str = "https://github.com/stellar/js-stellar-sdk/releases/tag/v17.3.0";
const JS_LTS_RELEASE: &str = "https://github.com/stellar/js-stellar-sdk/releases/tag/v16.4.0";
const GO_RELEASE: &str = "https://github.com/stellar/go-stellar-sdk/releases/tag/v0.8.0";
const PY_CHANGELOG: &str = "https://github.com/StellarCN/py-stellar-base/blob/main/CHANGELOG.md";
const ELIXIR_RELEASES: &str = "https://github.com/kommitters/stellar_sdk/releases";
const UPGRADE_GUIDE: &str = "https://stellar.org/blog/developers/bell-protocol-30-upgrade-guide";

/// Verified first Protocol 30 releases (official release notes).
const JS_FIRST: &str = "v17.3.0; 16.4.0 throws on muxed contract addresses";
const GO_FIRST: &str = "v0.8.0";

/// Readiness of a detected SDK version against verified Protocol 30 releases.
#[derive(Debug, PartialEq)]
pub(crate) enum Readiness {
    /// Version is at or above a verified Protocol 30 release.
    Ready,
    /// Version predates the first verified Protocol 30 release.
    Predates { first: &'static str },
    /// No verified threshold applies (unknown major line, or no evidence).
    Unknown,
}

pub(crate) fn scan(ctx: &FileCtx) -> Vec<Finding> {
    let name = Path::new(&ctx.rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    match name {
        "package.json" => js::scan(ctx),
        "deno.lock" => js::scan_deno_lock(ctx),
        "pyproject.toml" | "requirements.txt" => python::scan(ctx),
        "go.mod" => go::scan(ctx),
        "mix.exs" => elixir::scan(ctx),
        // Lockfiles are evidence sources only; findings point at the manifest.
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

// --- Structured shape validation (subset shape, not full schema): a
// malformed/wrong-shape companion errors the report, protects the
// baseline, and is never trusted as resolution; readable manifest
// detection continues.
// Text-scan lockfiles (yarn/pnpm/poetry/uv/mix) have no parser here and
// deliberately get no such claim.

/// package.json: a JSON object whose dependency sections, when present,
/// are objects. `{}` is valid; `[]`, scalars, and array sections are not.
fn valid_package_json(v: &serde_json::Value) -> bool {
    v.as_object().is_some_and(|o| {
        [
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ]
        .iter()
        .all(|k| o.get(*k).is_none_or(|s| s.is_object()))
    })
}

/// package-lock.json: an object with a non-empty `packages` (v2/v3) or
/// `dependencies` (v1) object whose entries are objects, with string
/// `version`/`name` when present (v1 nested `dependencies` likewise).
/// `{}`/`[]`/empty maps/wrong-typed entries are not trusted lockfiles.
/// Subset shape only, not npm's full schema.
fn valid_package_lock(text: &str) -> bool {
    fn entries(v: &serde_json::Value, v1: bool) -> bool {
        v.as_object().is_some_and(|m| {
            m.values().all(|e| {
                e.is_object()
                    && e.get("version").is_none_or(|x| x.is_string())
                    && e.get("name").is_none_or(|x| x.is_string())
                    && e.get("dependencies").is_none_or(|d| {
                        // v1 nests entry objects; v2/v3 lists range strings.
                        if v1 {
                            entries(d, true)
                        } else {
                            d.as_object()
                                .is_some_and(|m| m.values().all(|x| x.is_string()))
                        }
                    })
            })
        })
    }
    serde_json::from_str::<serde_json::Value>(text).is_ok_and(|v| {
        v.as_object().is_some_and(|o| {
            ["packages", "dependencies"].iter().any(|k| {
                o.get(*k)
                    .and_then(|x| x.as_object())
                    .is_some_and(|m| !m.is_empty())
            }) && o.get("packages").is_none_or(|x| entries(x, false))
                && o.get("dependencies").is_none_or(|x| entries(x, true))
        })
    })
}

/// deno.lock: a non-empty object carrying at least one known section,
/// each present section an object (`version` a string/number).
fn valid_deno_lock(v: &serde_json::Value) -> bool {
    v.as_object().is_some_and(|o| {
        !o.is_empty()
            && ["version", "npm", "jsr", "remote", "workspace"]
                .iter()
                .any(|k| o.contains_key(*k))
            && o.get("version")
                .is_none_or(|x| x.is_string() || x.is_number())
            && ["npm", "jsr", "remote", "workspace"]
                .iter()
                .all(|k| o.get(*k).is_none_or(|s| s.is_object()))
    })
}

/// Pipfile.lock: an object with `_meta` and a `default`/`develop` object.
fn valid_pipfile_lock(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text).is_ok_and(|v| {
        v.as_object().is_some_and(|o| {
            o.get("_meta").is_some_and(|m| m.is_object())
                && ["default", "develop"]
                    .iter()
                    .any(|k| o.get(*k).is_some_and(|s| s.is_object()))
        })
    })
}

fn sibling(ctx: &FileCtx, name: &str) -> Option<String> {
    let base = ctx.abs_path.as_ref()?.parent()?;
    ctx.read_companion(&base.join(name))
}

/// Find a lockfile by walking up from the manifest directory, bounded to a
/// project root (a `.git` directory) and a small depth so a monorepo package can
/// resolve the root lockfile without sweeping the filesystem. The walk checks
/// the manifest directory and at most 6 directories above it, and stops at the
/// first directory containing a `.git` entry; a lockfile beyond that bound is
/// not found. The bound is deliberate and is documented in the JS findings'
/// limitations text (see `js::LOCKFILE_SEARCH_BOUND`).
fn nearest_file(ctx: &FileCtx, name: &str) -> Option<String> {
    // Fail closed without a canonical scan root.
    let scan_root = ctx.scan_root.as_deref()?;
    let base = ctx.abs_path.as_ref()?.parent()?;
    let mut dir = Some(base);
    let mut depth = 0usize;
    while let Some(d) = dir {
        if !d.starts_with(scan_root) {
            break;
        }
        if let Some(s) = ctx.read_companion(&d.join(name)) {
            return Some(s);
        }
        if d.join(".git").exists() {
            break;
        }
        dir = d.parent();
        depth += 1;
        if depth > 6 {
            break;
        }
    }
    None
}

fn parse_major_minor(ver: &str) -> Option<(u32, u32)> {
    let v = ver.trim().trim_start_matches('v');
    let core: String = v
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut it = core.split('.');
    let major: u32 = it.next()?.parse().ok()?;
    let minor: u32 = it.next().unwrap_or("0").parse().unwrap_or(0);
    Some((major, minor))
}

/// A requirement is an exact pin if it is a bare semver with no range operator.
fn is_exact_pin(req: &str) -> bool {
    let r = req.trim();
    if r.is_empty() || r.contains(['^', '~', '>', '<', '*', '=', ' ', ',', '|', 'x']) {
        return false;
    }
    r.trim_start_matches('v')
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
}

fn quoted_after(s: &str) -> Option<String> {
    let q = s.chars().find(|c| *c == '"' || *c == '\'')?;
    let rest = &s[s.find(q)? + 1..];
    let end = rest.find(q)?;
    if end == 0 {
        None
    } else {
        Some(rest[..end].to_string())
    }
}

/// Return the text following the dependency name when it appears as an element
/// of a dependency array (`["stellar-sdk>=1.0", ...]`), with a word boundary
/// before it and a version separator after it.
fn array_dep_rest<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let mut from = 0usize;
    while let Some(pos) = line[from..].find(key) {
        let p = from + pos;
        let before_ok = p == 0 || {
            let b = line[..p].chars().last().unwrap();
            !b.is_alphanumeric() && b != '-' && b != '_' && b != '.'
        };
        let after = &line[p + key.len()..];
        let a0 = after.chars().next();
        let after_ok = a0.is_none()
            || matches!(
                a0.unwrap(),
                '=' | '>' | '<' | '~' | '!' | ' ' | '"' | '\'' | ',' | ';' | ']'
            );
        if before_ok && after_ok {
            return Some(after);
        }
        from = p + key.len();
    }
    None
}

/// Extract the version from the text following a Python dependency name,
/// skipping extras (`[dev]`), range operators and markers.
fn python_version_after(rest: &str) -> String {
    let mut s = rest.trim();
    if let Some(stripped) = s.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            s = stripped[end + 1..].trim_start();
        }
    }
    let s = s.trim_start_matches(|c: char| {
        c.is_whitespace() || matches!(c, '=' | '>' | '<' | '~' | '!' | '"' | '\'')
    });
    s.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        .collect()
}
/// Extract a `version` value from a line (JSON `"version": "x"` or TOML
/// `version = "x"`), tolerating a leading `:`/`=` and quotes.
fn version_in_line(line: &str) -> Option<String> {
    let idx = line.find("version")?;
    let rest = line[idx + "version".len()..].trim_start();
    let rest = rest.trim_start_matches([':', '=', '"', '\'', ' ']);
    let v: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
        .collect();
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

/// Result of resolving a dependency version from a lockfile.
enum LockResult {
    NotFound,
    One(String),
    /// More than one distinct version was found for the marker (ambiguous).
    Ambiguous,
}

/// Resolve the SDK version from a lockfile across several markers. Collects
/// distinct versions within a few lines after each marker so multiple
/// resolutions (monorepo / nested installs) are detected rather than silently
/// taking the first.
fn resolve_lock(content: &str, markers: &[&str]) -> LockResult {
    let lines: Vec<&str> = content.lines().collect();
    let mut found: Vec<String> = Vec::new();
    for marker in markers {
        for (i, line) in lines.iter().enumerate() {
            if !line.contains(marker) {
                continue;
            }
            for l in lines.iter().skip(i).take(4) {
                if let Some(v) = version_in_line(l) {
                    if !found.contains(&v) {
                        found.push(v);
                    }
                }
            }
        }
    }
    match found.len() {
        0 => LockResult::NotFound,
        1 => LockResult::One(found.remove(0)),
        _ => LockResult::Ambiguous,
    }
}

/// True for a Go pseudo-version (`vX.Y.Z-0.YYYYMMDDHHMMSS-hash` / `vX.0.0-…`).
/// Readiness cannot be inferred from the embedded timestamp.
fn is_pseudo_version(ver: &str) -> bool {
    let mut run = 0usize;
    for c in ver.chars() {
        if c.is_ascii_digit() {
            run += 1;
            if run >= 14 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// True for a semver prerelease (`17.3.0-rc.1`, `1.0.0-beta`, `v0.8.0-rc.1`).
/// A prerelease must not be treated as Ready merely because its numeric part
/// meets the stable threshold — its readiness is not provable from the version.
fn is_prerelease(ver: &str) -> bool {
    let v = ver
        .trim()
        .trim_start_matches('v')
        .trim_start_matches(['^', '~', '>', '=', ' ', '\'', '"']);
    let core_end = v
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(v.len());
    let core = &v[..core_end];
    let rest = &v[core_end..];
    if core.is_empty() || !rest.starts_with('-') {
        return false;
    }
    rest.chars().any(|c| c.is_ascii_alphabetic())
}

/// Find `marker` in the content and return the first `version` value within the
/// following few lines (covers JSON/TOML/YAML lockfile layouts).
fn lock_version(content: &str, marker: &str) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if !line.contains(marker) {
            continue;
        }
        for l in lines.iter().skip(i).take(4) {
            if let Some(v) = version_in_line(l) {
                return Some(v);
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn finding(
    ctx: &FileCtx,
    line_no: usize,
    raw: &str,
    explanation: String,
    recommendation: String,
    severity: Severity,
    confidence: Confidence,
    kind: Kind,
    sources: &[&str],
    limitations: &str,
) -> Finding {
    Finding::new(
        "SUR-1002",
        "Stellar SDK dependency predates Protocol 30",
        severity,
        confidence,
        kind,
        &ctx.rel_path,
    )
    .location(line_no, None, Some(raw))
    .explanation(&explanation)
    .recommendation(&recommendation)
    .sources(sources)
    .limitations(limitations)
}

/// Resolve the effective version: a lockfile value when present, otherwise the
/// manifest declaration (only meaningful when it is an exact pin).
fn effective<'a>(declared: &'a str, resolved: &'a Option<String>) -> (String, &'static str) {
    match resolved {
        Some(v) => (v.clone(), "resolved in the lockfile"),
        None if is_exact_pin(declared) => (
            declared.to_string(),
            "declared in the manifest (no lockfile found)",
        ),
        None => (
            declared.to_string(),
            "declared in the manifest (no lockfile found; range cannot be resolved)",
        ),
    }
}

// ---------------------------------------------------------------------------
// JavaScript / TypeScript
// ---------------------------------------------------------------------------

mod js {
    use super::*;

    const CURRENT: &str = "@stellar/stellar-sdk";
    const LEGACY: &str = "stellar-sdk";
    const SOROBAN_CLIENT: &str = "soroban-client";

    /// Lockfile search bound, surfaced in JS findings so a report reader can
    /// tell why a deeply nested monorepo package was not resolved.
    const LOCKFILE_SEARCH_BOUND: &str = "Lockfile search walks up at most 6 directories from the manifest, stops at a directory containing `.git`, and never leaves the scan root; a lockfile beyond that bound is not found.";

    pub(crate) fn scan(ctx: &FileCtx) -> Vec<Finding> {
        // Real JSON, dependency sections only: a `bin` entry, script,
        // description or comment-shaped text is not a dependency.
        let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&ctx.content) else {
            // Unparseable JSON has no readable sections, but this is a
            // reported error, never a silent skip.
            ctx.mark_assessment_error("not valid JSON");
            return Vec::new();
        };
        if !valid_package_json(&manifest) {
            // Protection + error only: readable dependency sections are
            // still scanned below (a wrong-shape sibling section must
            // never hide a finding).
            ctx.mark_assessment_error("package.json shape");
        }
        let mut out = Vec::new();
        for section in ["dependencies", "devDependencies", "optionalDependencies"] {
            let Some(map) = manifest.get(section).and_then(|v| v.as_object()) else {
                continue;
            };
            for (key, value) in map {
                let declared_raw = value
                    .as_str()
                    .map(|s| s.to_string())
                    .or_else(|| {
                        value
                            .get("version")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                    })
                    .unwrap_or_default();
                // npm alias: `"alias": "npm:@stellar/stellar-sdk@^17.3.0"`.
                let (pkg, declared) = match parse_npm_alias(&declared_raw) {
                    Some((p, v)) => (p, v),
                    None => (key.clone(), declared_raw),
                };
                if ![CURRENT, LEGACY, SOROBAN_CLIENT].contains(&pkg.as_str()) {
                    continue;
                }
                let line_no = dep_line(ctx, section, key);
                let raw = ctx.lines.get(line_no - 1).cloned().unwrap_or_default();
                let limitations = format!(
                    "SDK-version observation only; application-level compatibility is not asserted. {LOCKFILE_SEARCH_BOUND}"
                );
                if pkg == SOROBAN_CLIENT {
                    out.push(finding(
                        ctx,
                        line_no,
                        &raw,
                        format!("`{key}` is the obsolete `soroban-client` package ({declared}), superseded by @stellar/stellar-sdk long before Protocol 30; it has no CAP-84/CAP-88 definitions."),
                        "Replace soroban-client with @stellar/stellar-sdk 17.3.0+.".to_string(),
                        Severity::Medium,
                        Confidence::High,
                        Kind::Static,
                        &[JS_RELEASE, UPGRADE_GUIDE],
                        &limitations,
                    ));
                    continue;
                }
                let mut ambiguous = false;
                let resolved: Option<String> = match lockfile(ctx, &pkg) {
                    Some(LockResult::One(v)) => Some(v),
                    Some(LockResult::Ambiguous) => {
                        ambiguous = true;
                        None
                    }
                    _ => None,
                };
                // A lockfile resolution is preferred; otherwise the whole
                // declared constraint is evaluated (every `||` alternative).
                // An unsupported/invalid form is an explicit error, never a
                // silent Ready.
                let (mut verdict, mut ver, mut provenance) = match &resolved {
                    Some(v) => match evaluate(v) {
                        Declared::Exact { prerelease, .. } => (
                            if prerelease {
                                Readiness::Unknown
                            } else {
                                readiness(v)
                            },
                            v.clone(),
                            "resolved in the lockfile",
                        ),
                        _ => {
                            ctx.mark_unsupported_error(&format!(
                                "lockfile resolution `{v}` for `{pkg}` is not a valid exact version"
                            ));
                            continue;
                        }
                    },
                    None => match evaluate(&declared) {
                        Declared::Exact { ver, prerelease } => (
                            if prerelease {
                                Readiness::Unknown
                            } else {
                                readiness(&ver)
                            },
                            declared.clone(),
                            "declared in the manifest (no lockfile found)",
                        ),
                        Declared::Range {
                            guaranteed_ready: true,
                        } => (
                            Readiness::Ready,
                            declared.clone(),
                            "declared constraint (every alternative admits only the verified line; no lockfile found)",
                        ),
                        Declared::Range {
                            guaranteed_ready: false,
                        } => (
                            Readiness::Unknown,
                            declared.clone(),
                            "declared constraint (no lockfile; it admits versions outside the verified line, so the resolved version is not provable)",
                        ),
                        Declared::Unsupported => {
                            ctx.mark_unsupported_error(&format!(
                                "unsupported, invalid, or unsatisfiable `{pkg}` constraint `{declared}`"
                            ));
                            continue;
                        }
                    },
                };
                if ambiguous {
                    verdict = Readiness::Unknown;
                    ver = declared.clone();
                    provenance = "lockfile lists multiple resolutions (ambiguous)";
                }
                match verdict {
                    Readiness::Ready => {}
                    Readiness::Predates { first } => out.push(finding(
                        ctx,
                        line_no,
                        &raw,
                        format!("`{pkg}` is {ver} ({provenance}), not a verified Protocol 30 JavaScript SDK release ({first}). It may fail to decode Protocol 30 ledgers (CAP-88) and lacks complete CAP-84 W-address handling."),
                        format!("Upgrade @stellar/stellar-sdk to {first} and handle W (muxed contract) addresses in your own address validation (see SUR-1001)."),
                        Severity::Medium,
                        Confidence::High,
                        Kind::Static,
                        &[JS_RELEASE, JS_LTS_RELEASE, UPGRADE_GUIDE],
                        &limitations,
                    )),
                    Readiness::Unknown => out.push(unknown_finding(
                        ctx,
                        line_no,
                        &raw,
                        &pkg,
                        &ver,
                        provenance,
                        Some(LOCKFILE_SEARCH_BOUND),
                    )),
                }
            }
        }
        out
    }

    /// `deno.lock` is itself the evidence (a Deno library may have no
    /// package.json). Resolved `npm:` specifiers of the form
    /// `@stellar/stellar-sdk@17.0.1` are read from the parsed JSON; range
    /// specifiers (`@^17`) do not count as resolutions.
    pub(crate) fn scan_deno_lock(ctx: &FileCtx) -> Vec<Finding> {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&ctx.content) else {
            ctx.mark_assessment_error("not valid JSON");
            return Vec::new();
        };
        if !valid_deno_lock(&v) {
            // Protection + error only; readable specifiers still scanned.
            ctx.mark_assessment_error("deno.lock shape");
        }
        let mut strings = Vec::new();
        collect_strings(&v, &mut strings);
        let mut versions: Vec<String> = Vec::new();
        for s in &strings {
            let mut from = 0;
            while let Some(pos) = s[from..].find(&format!("{CURRENT}@")) {
                let rest = &s[from + pos + CURRENT.len() + 1..];
                let ver: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
                    .collect();
                if ver.split('.').count() >= 3
                    && ver.chars().next().is_some_and(|c| c.is_ascii_digit())
                    && !versions.contains(&ver)
                {
                    versions.push(ver);
                }
                from += pos + CURRENT.len() + 1;
            }
        }
        let mut out = Vec::new();
        for ver in versions {
            let line_no = ctx
                .lines
                .iter()
                .position(|l| l.contains(&format!("{CURRENT}@{ver}")))
                .map(|i| i + 1)
                .unwrap_or(1);
            let raw = ctx.lines.get(line_no - 1).cloned().unwrap_or_default();
            match if is_prerelease(&ver) {
                Readiness::Unknown
            } else {
                readiness(&ver)
            } {
                Readiness::Ready => {}
                Readiness::Predates { first } => out.push(finding(
                    ctx,
                    line_no,
                    &raw,
                    format!("deno.lock resolves `{CURRENT}` to {ver}, not a verified Protocol 30 JavaScript SDK release ({first})."),
                    format!("Upgrade @stellar/stellar-sdk to {first} and regenerate deno.lock."),
                    Severity::Medium,
                    Confidence::High,
                    Kind::Static,
                    &[JS_RELEASE, UPGRADE_GUIDE],
                    "SDK-version observation only, from deno.lock resolved specifiers.",
                )),
                Readiness::Unknown => out.push(unknown_finding(
                    ctx,
                    line_no,
                    &raw,
                    CURRENT,
                    &ver,
                    "resolved in deno.lock",
                    None,
                )),
            }
        }
        out
    }

    fn collect_strings(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out)),
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    out.push(k.clone());
                    collect_strings(x, out);
                }
            }
            _ => {}
        }
    }

    fn parse_npm_alias(value: &str) -> Option<(String, String)> {
        let rest = value.strip_prefix("npm:")?;
        match rest.rfind('@') {
            Some(i) if i > 0 => Some((rest[..i].to_string(), rest[i + 1..].to_string())),
            _ => Some((rest.to_string(), "*".to_string())),
        }
    }

    fn dep_line(ctx: &FileCtx, section: &str, key: &str) -> usize {
        let start = ctx
            .lines
            .iter()
            .position(|l| l.contains(&format!("\"{section}\"")))
            .unwrap_or(0);
        ctx.lines
            .iter()
            .skip(start)
            .position(|l| l.contains(&format!("\"{key}\"")))
            .map(|i| start + i + 1)
            .unwrap_or(1)
    }

    fn lockfile(ctx: &FileCtx, pkg: &str) -> Option<LockResult> {
        // Consult all candidates first (baseline protection must see a
        // refused later candidate); resolution priority is unchanged.
        let package_lock = nearest_file(ctx, "package-lock.json");
        let others: Vec<Option<String>> = ["yarn.lock", "pnpm-lock.yaml"]
            .iter()
            .map(|n| nearest_file(ctx, n))
            .collect();
        if package_lock
            .as_deref()
            .is_some_and(|c| !valid_package_lock(c))
        {
            ctx.mark_companion_error("consulted package-lock.json is malformed or wrong-shape (subset shape check) and was not trusted as resolution");
        }
        if ctx.companion_failed() {
            // A refused/malformed consulted companion may have been the
            // authoritative resolution: no stale fallback.
            return None;
        }
        if let Some(content) = package_lock.as_deref().filter(|c| valid_package_lock(c)) {
            match package_lock_versions(content, pkg) {
                LockResult::NotFound => {}
                other => return Some(other),
            }
        }
        for content in others.iter().flatten() {
            match resolve_lock(content, &[&format!("{pkg}@")]) {
                LockResult::NotFound => continue,
                other => return Some(other),
            }
        }
        None
    }

    /// Parsed package-lock `packages`: entries installed as `pkg`, plus
    /// alias installs whose entry `name` is `pkg`. Distinct versions only.
    fn package_lock_versions(content: &str, pkg: &str) -> LockResult {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(content) else {
            return LockResult::NotFound;
        };
        let mut found: Vec<String> = Vec::new();
        if let Some(map) = v.get("packages").and_then(|p| p.as_object()) {
            for (path, entry) in map {
                let installed = path
                    .rsplit("node_modules/")
                    .next()
                    .is_some_and(|n| n == pkg && path.contains("node_modules/"));
                let aliased = entry.get("name").and_then(|n| n.as_str()) == Some(pkg);
                if installed || aliased {
                    if let Some(ver) = entry.get("version").and_then(|x| x.as_str()) {
                        if !found.iter().any(|f| f == ver) {
                            found.push(ver.to_string());
                        }
                    }
                }
            }
        }
        // v1: `dependencies` keyed by package, nesting shadowed copies.
        fn walk(
            map: &serde_json::Map<String, serde_json::Value>,
            pkg: &str,
            found: &mut Vec<String>,
        ) {
            for (name, entry) in map {
                if name == pkg {
                    if let Some(ver) = entry.get("version").and_then(|x| x.as_str()) {
                        if !found.iter().any(|f| f == ver) {
                            found.push(ver.to_string());
                        }
                    }
                }
                if let Some(nested) = entry.get("dependencies").and_then(|d| d.as_object()) {
                    walk(nested, pkg, found);
                }
            }
        }
        if found.is_empty() {
            if let Some(map) = v.get("dependencies").and_then(|d| d.as_object()) {
                walk(map, pkg, &mut found);
            }
        }
        match found.len() {
            0 => LockResult::NotFound,
            1 => LockResult::One(found.remove(0)),
            _ => LockResult::Ambiguous,
        }
    }

    /// Outcome of evaluating a declared npm constraint in full.
    enum Declared {
        Exact {
            ver: String,
            prerelease: bool,
        },
        /// A range we could model; `true` only when *every* version every
        /// `||` alternative admits is on the verified Ready line.
        Range {
            guaranteed_ready: bool,
        },
        /// Dist-tag, URL/`file:`/`workspace:`/`catalog:` specifier, invalid
        /// syntax, or an unsatisfiable branch: not modelled, never guessed.
        Unsupported,
    }

    type Ver = (u64, u64, u64);
    /// Stable-version interval `[low, high)`; `None` is unbounded. Stable
    /// semver is discrete, so `>17.3.0` starts at `17.3.1` and `<=17.3.0`
    /// ends there too.
    type Interval = (Option<Ver>, Option<Ver>);

    struct Partial {
        parts: [u64; 3],
        /// Numeric components actually written (0 for `*`, 2 for `17.3.x`).
        specified: usize,
        prerelease: bool,
    }

    fn parse_partial(s: &str) -> Option<Partial> {
        let s = s.strip_prefix('v').unwrap_or(s);
        if s.is_empty() {
            return None;
        }
        let (s, build) = match s.split_once('+') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        if build.is_some_and(|b| {
            b.is_empty()
                || !b
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        }) {
            return None;
        }
        let (core, pre) = match s.split_once('-') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        if pre.is_some_and(|p| {
            p.is_empty()
                || p.split('.').any(|i| {
                    i.is_empty() || !i.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                })
        }) {
            return None;
        }
        let mut parts = [0u64; 3];
        let mut specified = 0usize;
        let mut wildcard = false;
        let comps: Vec<&str> = core.split('.').collect();
        if comps.len() > 3 {
            return None;
        }
        for (i, c) in comps.iter().enumerate() {
            if matches!(*c, "x" | "X" | "*") {
                wildcard = true;
            } else if wildcard || c.is_empty() || !c.chars().all(|d| d.is_ascii_digit()) {
                return None;
            } else {
                parts[i] = c.parse().ok()?;
                specified = i + 1;
            }
        }
        if pre.is_some() && specified != 3 {
            return None;
        }
        Some(Partial {
            parts,
            specified,
            prerelease: pre.is_some(),
        })
    }

    fn bump(v: Ver, at: usize) -> Option<Ver> {
        match at {
            0 => Some((v.0.checked_add(1)?, 0, 0)),
            1 => Some((v.0, v.1.checked_add(1)?, 0)),
            _ => Some((v.0, v.1, v.2.checked_add(1)?)),
        }
    }

    /// One comparator (`^17.3.0`, `>=17.3`, `17.x`, …) as an interval, with
    /// npm semantics for partial versions (`>17.3` is `>=17.4.0`, `<=17` is
    /// `<18.0.0`, `^0.0.3` admits only `0.0.3`).
    fn comparator(tok: &str) -> Option<(Interval, bool, Option<Partial>)> {
        let (op, rest) = ["~>", ">=", "<=", ">", "<", "=", "^", "~"]
            .iter()
            .find_map(|o| tok.strip_prefix(o).map(|r| (*o, r)))
            .unwrap_or(("", tok));
        let p = parse_partial(rest)?;
        let base: Ver = (p.parts[0], p.parts[1], p.parts[2]);
        let pre = p.prerelease;
        if p.specified == 0 {
            // `*` / `x` / `>=*` admit anything; `>*`, `<*` etc. admit nothing.
            return matches!(op, "" | "=" | "^" | "~" | "~>" | ">=").then_some((
                (None, None),
                pre,
                None,
            ));
        }
        let last = p.specified - 1;
        let interval: Interval = match op {
            "" | "=" => (Some(base), Some(bump(base, last)?)),
            ">=" => (Some(base), None),
            ">" => (Some(bump(base, last)?), None),
            "<" => (None, Some(base)),
            "<=" => (None, Some(bump(base, last)?)),
            "^" => {
                let high = if p.specified == 1 || base.0 > 0 {
                    bump(base, 0)?
                } else if p.specified == 2 || base.1 > 0 {
                    bump(base, 1)?
                } else {
                    bump(base, 2)?
                };
                (Some(base), Some(high))
            }
            _ => (
                // `~` / `~>`
                Some(base),
                Some(bump(base, if p.specified == 1 { 0 } else { 1 })?),
            ),
        };
        let exact = (matches!(op, "" | "=") && p.specified == 3).then_some(p);
        Some((interval, pre, exact))
    }

    fn intersect(a: Interval, b: Interval) -> Interval {
        let low = match (a.0, b.0) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (x, y) => x.or(y),
        };
        let high = match (a.1, b.1) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        };
        (low, high)
    }

    /// Evaluate a whole npm constraint: every `||` alternative, every
    /// space-separated (AND) comparator in it, hyphen ranges and wildcards.
    /// A first alternative that looks Ready proves nothing about the rest
    /// (`17.3.0 || 12.0.0` admits 12.0.0). Anything not modelled, invalid,
    /// or unsatisfiable is `Unsupported`, never silently Ready.
    fn evaluate(declared: &str) -> Declared {
        let text = declared.trim();
        if text.is_empty() {
            return Declared::Unsupported;
        }
        let branches: Vec<&str> = text.split("||").collect();
        let mut intervals: Vec<Interval> = Vec::new();
        let mut any_prerelease = false;
        let mut single_exact: Option<Partial> = None;
        for branch in &branches {
            let branch = branch.trim();
            if branch.is_empty() {
                return Declared::Unsupported;
            }
            let mut interval: Interval = (None, None);
            let mut count = 0usize;
            let mut exact: Option<Partial> = None;
            if let Some((lo, hi)) = branch.split_once(" - ") {
                // Hyphen range; a partial right side is inclusive of its line.
                let (Some(lo), Some(hi)) = (parse_partial(lo.trim()), parse_partial(hi.trim()))
                else {
                    return Declared::Unsupported;
                };
                if lo.specified == 0 || hi.specified == 0 {
                    return Declared::Unsupported;
                }
                any_prerelease |= lo.prerelease || hi.prerelease;
                let Some(high) = bump((hi.parts[0], hi.parts[1], hi.parts[2]), hi.specified - 1)
                else {
                    return Declared::Unsupported;
                };
                interval = (Some((lo.parts[0], lo.parts[1], lo.parts[2])), Some(high));
            } else {
                // Join a bare operator with its version (`>= 17.3.0`).
                let mut toks: Vec<String> = Vec::new();
                for t in branch.split_whitespace() {
                    if toks.last().is_some_and(|l: &String| {
                        ["~>", ">=", "<=", ">", "<", "=", "^", "~"].contains(&l.as_str())
                    }) {
                        toks.last_mut().unwrap().push_str(t);
                    } else {
                        toks.push(t.to_string());
                    }
                }
                for tok in &toks {
                    let Some((iv, pre, ex)) = comparator(tok) else {
                        return Declared::Unsupported;
                    };
                    any_prerelease |= pre;
                    interval = intersect(interval, iv);
                    exact = ex;
                    count += 1;
                }
                if count != 1 {
                    exact = None;
                }
            }
            if let (Some(lo), Some(hi)) = interval {
                if lo >= hi {
                    return Declared::Unsupported; // unsatisfiable branch
                }
            }
            if interval.1 == Some((0, 0, 0)) {
                return Declared::Unsupported;
            }
            if branches.len() == 1 {
                single_exact = exact;
            }
            intervals.push(interval);
        }
        if let Some(p) = single_exact {
            return Declared::Exact {
                ver: format!("{}.{}.{}", p.parts[0], p.parts[1], p.parts[2]),
                prerelease: p.prerelease,
            };
        }
        // Ready is verified only for 17.3+ within major 17, and npm
        // prerelease admission is not modelled, so a prerelease comparator
        // can never guarantee Ready.
        let guaranteed_ready = !any_prerelease
            && intervals.iter().all(|(lo, hi)| {
                lo.is_some_and(|l| l >= (17, 3, 0)) && hi.is_some_and(|h| h <= (18, 0, 0))
            });
        Declared::Range { guaranteed_ready }
    }

    pub(super) fn readiness(ver: &str) -> Readiness {
        let patch: u32 = ver
            .trim()
            .trim_start_matches('v')
            .split('.')
            .nth(2)
            .map(|p| {
                p.chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
            })
            .and_then(|p| p.parse().ok())
            .unwrap_or(0);
        match parse_major_minor(ver) {
            Some((17, m)) if m >= 3 => Readiness::Ready,
            // 16.4.0's own release notes say Address/scValToNative/helpers
            // throw on muxed contract addresses: not ready. Later 16.4.x /
            // 16.5+ was not verified in this audit, so it is manual review,
            // never auto-Ready and never a proven defect.
            Some((16, 4)) if patch > 0 => Readiness::Unknown,
            Some((16, m)) if m > 4 => Readiness::Unknown,
            Some((16, _)) | Some((17, _)) => Readiness::Predates { first: JS_FIRST },
            Some((mj, _)) if mj < 16 => Readiness::Predates { first: JS_FIRST },
            _ => Readiness::Unknown,
        }
    }
}

// ---------------------------------------------------------------------------
// Python
// ---------------------------------------------------------------------------

mod python {
    use super::*;

    const KEY: &str = "stellar-sdk";

    pub(crate) fn scan(ctx: &FileCtx) -> Vec<Finding> {
        let name = Path::new(&ctx.rel_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let (found, unsupported) = if name == "requirements.txt" {
            scan_requirements(&ctx.content)
        } else {
            match toml::from_str::<toml::Value>(&ctx.content) {
                Ok(v) => {
                    let mut decls = Vec::new();
                    collect(&v, Ctx::No, &mut decls);
                    let unsupported = decls.iter().any(|d| d.is_err());
                    let found = decls
                        .into_iter()
                        .find_map(|d| d.ok())
                        .map(|ver| (dep_line(&ctx.content), ver));
                    (found, unsupported)
                }
                Err(_) => {
                    // Even when a dependency line is readable (detection
                    // continues), invalid TOML is an explicit error.
                    ctx.mark_assessment_error("not valid TOML");
                    (find_python_dep_text(&ctx.content), false)
                }
            }
        };
        if unsupported {
            ctx.mark_unsupported_error("unintelligible or unsupported `stellar-sdk` declaration");
        }
        let Some((line_no, declared)) = found else {
            return Vec::new();
        };
        let raw = ctx.lines[line_no - 1].clone();
        let resolved = lockfile_version(ctx);
        let (ver, provenance) = effective(&declared, &resolved);
        // No released Python SDK carries Protocol 30 (support is "Pending").
        vec![unknown_finding(
            ctx, line_no, &raw, KEY, &ver, provenance, None,
        )]
    }

    /// PEP 503 name normalisation (`Stellar_SDK`, `stellar.sdk` → `stellar-sdk`).
    fn normalize(s: &str) -> String {
        let mut out = String::new();
        for c in s.trim().chars() {
            if matches!(c, '-' | '_' | '.') {
                if !out.ends_with('-') {
                    out.push('-');
                }
            } else {
                out.extend(c.to_lowercase());
            }
        }
        out.trim_matches('-').to_string()
    }

    fn valid_python_version(v: &str) -> bool {
        !v.is_empty()
            && v.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
            && v.chars().any(|c| c.is_ascii_digit())
            && v.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '*' | '+' | '!' | '-' | '_')
            })
    }

    /// A PEP 508 requirement string: `None` when it names another package,
    /// `Some(Err)` when it names `stellar-sdk` in a form we cannot read.
    fn parse_requirement(s: &str) -> Option<Result<String, ()>> {
        let s = s.trim();
        let name_end = s
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .unwrap_or(s.len());
        if name_end == 0 || normalize(&s[..name_end]) != KEY {
            return None;
        }
        let mut rest = s[name_end..].trim_start();
        if let Some(r) = rest.strip_prefix('[') {
            // Extras: `[dev, test]`.
            let Some(end) = r.find(']') else {
                return Some(Err(()));
            };
            if !r[..end]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ',' | ' '))
            {
                return Some(Err(()));
            }
            rest = r[end + 1..].trim_start();
        }
        let rest = rest.split(';').next().unwrap_or("").trim();
        if rest.is_empty() {
            return Some(Ok(String::new()));
        }
        if let Some(url) = rest.strip_prefix('@') {
            let url = url.trim();
            return Some(if url.is_empty() || url.contains(char::is_whitespace) {
                Err(())
            } else {
                Ok(String::new()) // direct reference: detected, no version
            });
        }
        let mut first = None;
        for spec in rest.split(',') {
            let spec = spec.trim();
            let Some(op) = ["===", "==", "!=", "<=", ">=", "~=", "<", ">"]
                .iter()
                .find(|o| spec.starts_with(**o))
            else {
                return Some(Err(()));
            };
            let v = spec[op.len()..].trim();
            if !valid_python_version(v) {
                return Some(Err(()));
            }
            first.get_or_insert_with(|| v.to_string());
        }
        Some(Ok(first.unwrap_or_default()))
    }

    /// A Poetry version constraint (`^10.0`, `~10`, `>=10,<11`, `*`,
    /// `10.*`, `^10 || ^11`).
    fn poetry_version(s: &str) -> Result<String, ()> {
        let mut first = None;
        for alt in s.split("||") {
            for spec in alt.split(',') {
                let spec = spec.trim();
                if spec == "*" {
                    continue;
                }
                let v = ["^", "~", ">=", "<=", "!=", "==", ">", "<", "="]
                    .iter()
                    .find_map(|o| spec.strip_prefix(o))
                    .unwrap_or(spec)
                    .trim();
                if !valid_python_version(v) {
                    return Err(());
                }
                first.get_or_insert_with(|| v.to_string());
            }
        }
        if s.trim().is_empty() {
            return Err(());
        }
        Ok(first.unwrap_or_default())
    }

    /// A keyed (Poetry-style) declaration value: constraint string, inline
    /// table (`{version=…}` / `{git=…}` / `{path=…}`), or an array of such
    /// tables (per-Python-version constraints).
    fn keyed_value(v: &toml::Value) -> Result<String, ()> {
        match v {
            toml::Value::String(s) => poetry_version(s),
            toml::Value::Table(t) => {
                if let Some(ver) = t.get("version") {
                    return ver.as_str().map(poetry_version).unwrap_or(Err(()));
                }
                if ["git", "path", "url", "file"]
                    .iter()
                    .any(|k| t.get(*k).is_some_and(|x| x.is_str()))
                {
                    return Ok(String::new());
                }
                Err(())
            }
            toml::Value::Array(a) if !a.is_empty() && a.iter().all(|x| x.is_table()) => {
                let mut first = None;
                for x in a {
                    let v = keyed_value(x)?;
                    first.get_or_insert(v);
                }
                Ok(first.unwrap_or_default())
            }
            _ => Err(()),
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Ctx {
        No,
        /// Under a dependency key whose groups/arrays hold requirements.
        Deps,
        /// Directly under `dependencies`/`dev-dependencies`: a table here
        /// is keyed by package name (Poetry), an array holds requirements.
        Keyed,
    }

    /// Walk parsed pyproject TOML in dependency contexts only — project,
    /// optional/dependency-groups, build-system, Poetry/uv/PDM/Hatch/Rye
    /// style tables, multiline arrays included by construction. A project
    /// name, description, keywords, or unrelated tool config mentioning
    /// the SDK is never a declaration, and non-Stellar declarations are
    /// never errors however they are written.
    fn collect(v: &toml::Value, ctx: Ctx, out: &mut Vec<Result<String, ()>>) {
        const DEP_KEYS: &[&str] = &[
            "optional-dependencies",
            "extra-dependencies",
            "dependency-groups",
            "constraint-dependencies",
            "override-dependencies",
            "requires",
        ];
        match v {
            toml::Value::Table(t) => {
                for (k, x) in t {
                    let key = normalize(k);
                    if ctx == Ctx::Keyed {
                        if key == KEY {
                            out.push(keyed_value(x));
                        }
                    } else if matches!(key.as_str(), "dependencies" | "dev-dependencies") {
                        collect(x, Ctx::Keyed, out);
                    } else if DEP_KEYS.contains(&key.as_str()) {
                        collect(x, Ctx::Deps, out);
                    } else {
                        collect(x, ctx, out);
                    }
                }
            }
            toml::Value::Array(a) => {
                for x in a {
                    match x {
                        toml::Value::String(s) if ctx != Ctx::No => {
                            if let Some(d) = parse_requirement(s) {
                                out.push(d);
                            }
                        }
                        // e.g. dependency-groups `{include-group = "test"}`:
                        // not a package declaration.
                        toml::Value::Table(_) if ctx != Ctx::No => {}
                        _ => collect(x, ctx, out),
                    }
                }
            }
            toml::Value::String(s) if ctx != Ctx::No => {
                // A bare string where a dependency list/table belongs is
                // the wrong shape; only a Stellar one is our error.
                if parse_requirement(s).is_some() {
                    out.push(Err(()));
                }
            }
            _ => {}
        }
    }

    fn dep_line(content: &str) -> usize {
        for (i, line) in content.lines().enumerate() {
            let t = line.trim();
            if t.starts_with('#')
                || ["name", "description", "keywords"]
                    .iter()
                    .any(|k| t.starts_with(k) && t[k.len()..].trim_start().starts_with('='))
            {
                continue;
            }
            let norm: String = t
                .chars()
                .map(|c| match c {
                    '_' | '.' => '-',
                    c => c.to_ascii_lowercase(),
                })
                .collect();
            if norm.match_indices(KEY).any(|(p, _)| {
                let before = norm[..p].chars().last();
                let after = norm[p + KEY.len()..].chars().next();
                !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '-')
                    && !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '-')
            }) {
                return i + 1;
            }
        }
        1
    }

    fn scan_requirements(content: &str) -> (Option<(usize, String)>, bool) {
        // Join backslash continuations (`--hash=` lines), keeping the
        // starting line number.
        let mut logical: Vec<(usize, String)> = Vec::new();
        for (i, line) in content.lines().enumerate() {
            if let Some(last) = logical.last_mut() {
                if last.1.trim_end().ends_with('\\') {
                    let cut = last.1.trim_end().len() - 1;
                    last.1.truncate(cut);
                    last.1.push(' ');
                    last.1.push_str(line.trim());
                    continue;
                }
            }
            logical.push((i + 1, line.to_string()));
        }
        let mut found = None;
        let mut unsupported = false;
        for (line_no, line) in logical {
            let mut t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            // A comment needs whitespace before `#`; `#egg=` fragments stay.
            if let Some(p) = t.find(" #").or_else(|| t.find("\t#")) {
                t = t[..p].trim_end();
            }
            let owned: String = t
                .split_whitespace()
                .filter(|w| !w.starts_with("--hash="))
                .collect::<Vec<_>>()
                .join(" ");
            let t = owned.as_str();
            let editable = t
                .strip_prefix("-e ")
                .or_else(|| t.strip_prefix("--editable "))
                .or_else(|| t.strip_prefix("--editable="));
            if t.starts_with('-') && editable.is_none() {
                continue; // -r/-c/--index-url/…: not a declaration here
            }
            let t = editable.unwrap_or(t).trim();
            if let Some(p) = t.find("#egg=") {
                let egg = t[p + 5..].split(['&', ';', ' ']).next().unwrap_or("");
                if normalize(egg) == KEY {
                    found.get_or_insert((line_no, String::new()));
                }
                continue;
            }
            match parse_requirement(t) {
                Some(Ok(ver)) => {
                    found.get_or_insert((line_no, ver));
                }
                Some(Err(())) => unsupported = true,
                None => {
                    // A bare SDK archive/VCS URL with no `#egg=`.
                    let norm = normalize(t);
                    if (t.contains("://") || t.contains(".whl") || t.contains(".tar.gz"))
                        && norm.contains(KEY)
                    {
                        found.get_or_insert((line_no, String::new()));
                    }
                }
            }
        }
        (found, unsupported)
    }

    /// Text fallback used only when pyproject.toml is not valid TOML (an
    /// error is already recorded; a readable declaration still counts).
    fn find_python_dep_text(content: &str) -> Option<(usize, String)> {
        for (i, line) in content.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let rest: Option<&str> = if let Some(r0) = t.strip_prefix(KEY) {
                let r = r0.trim_start();
                if r.starts_with('=') || r.starts_with('{') {
                    Some(r)
                } else {
                    None
                }
            } else if t.contains('[') && t.contains(']') {
                array_dep_rest(t, KEY)
            } else {
                None
            };
            let Some(rest) = rest else { continue };
            if rest
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                continue;
            }
            return Some((i + 1, python_version_after(rest)));
        }
        None
    }

    fn lockfile_version(ctx: &FileCtx) -> Option<String> {
        // All candidates consulted first; priority unchanged. Poetry/uv
        // are text scans with no parser here, so only Pipfile.lock (JSON)
        // has a malformed state.
        let texts: Vec<Option<String>> = ["poetry.lock", "uv.lock"]
            .iter()
            .map(|n| sibling(ctx, n))
            .collect();
        let pipfile = sibling(ctx, "Pipfile.lock");
        if pipfile.as_deref().is_some_and(|c| !valid_pipfile_lock(c)) {
            ctx.mark_companion_error("consulted Pipfile.lock is malformed or wrong-shape (subset shape check) and was not trusted as resolution");
        }
        if ctx.companion_failed() {
            return None;
        }
        for content in texts.iter().flatten() {
            if let Some(v) = lock_version(content, KEY) {
                return Some(v);
            }
        }
        if let Some(content) = pipfile.as_deref().filter(|c| valid_pipfile_lock(c)) {
            if let Some(v) = lock_version(content, KEY) {
                return Some(v.trim_start_matches('=').to_string());
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Go
// ---------------------------------------------------------------------------

mod go {
    use super::*;

    const MODULE: &str = "github.com/stellar/go-stellar-sdk";
    /// The Go monorepo. The Bell guide points to `go-stellar-sdk` for the Go
    /// SDK; no verified Protocol 30 release threshold is established for this
    /// module, so it is reported as manual-review rather than a guessed minimum.
    const MODULE_ALT: &str = "github.com/stellar/go";

    pub(crate) fn scan(ctx: &FileCtx) -> Vec<Finding> {
        let parsed = parse_go_mod(&ctx.content);
        if parsed.unsupported {
            ctx.mark_unsupported_error("unintelligible or unsupported Stellar module declaration");
        }
        let mut out = Vec::new();
        if let Some((line_no, declared)) = parsed.require(MODULE) {
            let raw = ctx.lines[line_no - 1].clone();
            out.extend(go_finding(
                ctx,
                line_no,
                &raw,
                MODULE,
                &declared,
                &ctx.content,
            ));
        }
        if let Some((line_no, _)) = parsed.require(MODULE_ALT) {
            let raw = ctx.lines[line_no - 1].clone();
            out.push(unknown_finding(
                ctx,
                line_no,
                &raw,
                MODULE_ALT,
                "",
                "detected in go.mod (no verified Protocol 30 release threshold)",
                None,
            ));
        }
        out
    }

    struct GoMod {
        requires: Vec<(String, usize, String)>,
        unsupported: bool,
    }

    impl GoMod {
        fn require(&self, module: &str) -> Option<(usize, String)> {
            self.requires
                .iter()
                .find(|(m, _, _)| m == module)
                .map(|(_, l, v)| (*l, v.clone()))
        }
    }

    fn valid_go_version(v: &str) -> bool {
        let Some(rest) = v.strip_prefix('v') else {
            return false;
        };
        let (core, suffix) = match rest.find(['-', '+']) {
            Some(p) => (&rest[..p], &rest[p..]),
            None => (rest, ""),
        };
        let comps: Vec<&str> = core.split('.').collect();
        (2..=3).contains(&comps.len())
            && comps
                .iter()
                .all(|c| !c.is_empty() && c.chars().all(|d| d.is_ascii_digit()))
            && suffix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '+'))
            && !suffix.ends_with(['-', '.', '+'])
    }

    /// Directive-aware `go.mod` read (single-line and block forms).
    /// `exclude`/`retract` are not dependencies and never errors; a Stellar
    /// `require` with no/invalid version, a major-suffix SDK module, a
    /// Stellar `replace` with no `require`, or a Stellar module outside
    /// any directive we model is explicit unsupported, not a silent skip.
    /// Non-Stellar lines are never errors.
    fn parse_go_mod(content: &str) -> GoMod {
        let relevant =
            |m: &str| m == MODULE || m == MODULE_ALT || m.starts_with(&format!("{MODULE}/"));
        let mut requires = Vec::new();
        let mut replaced: Vec<String> = Vec::new();
        let mut unsupported = false;
        let mut block: Option<String> = None;
        for (i, line) in content.lines().enumerate() {
            let t = line.split("//").next().unwrap_or("").trim();
            if t.is_empty() {
                continue;
            }
            let (directive, rest) = if let Some(b) = &block {
                if t.starts_with(')') {
                    block = None;
                    continue;
                }
                (b.clone(), t)
            } else {
                let (word, rest) = match t.split_once(char::is_whitespace) {
                    Some((w, r)) => (w, r.trim()),
                    None => (t, ""),
                };
                if rest == "(" {
                    block = Some(word.to_string());
                    continue;
                }
                (word.to_string(), rest)
            };
            match directive.as_str() {
                "require" => {
                    let mut toks = rest.split_whitespace();
                    let Some(module) = toks.next() else { continue };
                    if !relevant(module) {
                        continue;
                    }
                    match toks.next() {
                        Some(v)
                            if (module == MODULE || module == MODULE_ALT)
                                && valid_go_version(v) =>
                        {
                            requires.push((module.to_string(), i + 1, v.to_string()))
                        }
                        _ => unsupported = true,
                    }
                }
                "replace" => {
                    let left = rest.split("=>").next().unwrap_or("").trim();
                    if let Some(module) = left.split_whitespace().next() {
                        if relevant(module) {
                            replaced.push(module.to_string());
                        }
                    }
                }
                "module" | "go" | "toolchain" | "exclude" | "retract" | "use" => {}
                _ => {
                    if t.split_whitespace().any(relevant) {
                        unsupported = true;
                    }
                }
            }
        }
        // A replace only takes effect on a required module; on its own the
        // SDK's presence/version is not provable from this file.
        if replaced
            .iter()
            .any(|m| !requires.iter().any(|(r, _, _)| r == m))
        {
            unsupported = true;
        }
        GoMod {
            requires,
            unsupported,
        }
    }

    fn go_finding(
        ctx: &FileCtx,
        line_no: usize,
        raw: &str,
        module: &str,
        declared: &str,
        content: &str,
    ) -> Vec<Finding> {
        let replace = go_replace(content, module);
        let (verdict, ver, provenance) = match replace {
            Replace::Version(v) => {
                if is_prerelease(&v) {
                    (
                        Readiness::Unknown,
                        v,
                        "replace target is a prerelease (readiness not provable)",
                    )
                } else {
                    (readiness(&v), v, "resolved via replace directive")
                }
            }
            Replace::Path => (
                Readiness::Unknown,
                declared.to_string(),
                "replaced by a local/path module (version not provable)",
            ),
            Replace::None => {
                if is_pseudo_version(declared) {
                    (
                        Readiness::Unknown,
                        declared.to_string(),
                        "pseudo-version (protocol readiness is not inferable from the timestamp)",
                    )
                } else if is_prerelease(declared) {
                    (
                        Readiness::Unknown,
                        declared.to_string(),
                        "prerelease (protocol readiness is not provable from the version)",
                    )
                } else {
                    (
                        readiness(declared),
                        declared.to_string(),
                        "required in go.mod (authoritative for the build)",
                    )
                }
            }
        };
        match verdict {
            Readiness::Ready => Vec::new(),
            Readiness::Predates { first } => vec![finding(
                ctx,
                line_no,
                raw,
                format!("{module} is {ver} ({provenance}), older than the first Protocol 30 Go SDK release ({first}). The Protocol 30 Go SDK carries CAP-84/CAP-88 XDR and muxed contract (W) address support."),
                format!("Upgrade {module} to {first} and handle W (muxed contract) addresses in your own address validation (see SUR-1001)."),
                Severity::Medium,
                Confidence::High,
                Kind::Static,
                &[GO_RELEASE, UPGRADE_GUIDE],
                "SDK-version observation only; application-level compatibility is not asserted.",
            )],
            Readiness::Unknown => vec![unknown_finding(ctx, line_no, raw, module, &ver, provenance, None)],
        }
    }

    fn readiness(ver: &str) -> Readiness {
        match parse_major_minor(ver) {
            Some((0, m)) if m >= 8 => Readiness::Ready,
            Some((0, _)) => Readiness::Predates { first: GO_FIRST },
            _ => Readiness::Unknown,
        }
    }
}

/// A `replace` directive outcome for a module.
enum Replace {
    None,
    Version(String),
    /// Replaced by a local path or another source with no usable version.
    Path,
}

/// Parse `replace` directives for `module` (single-line and `replace ( … )`
/// block forms). Returns the first matching directive.
fn go_replace(content: &str, module: &str) -> Replace {
    let mut in_block = false;
    for line in content.lines() {
        let t = line.trim();
        if in_block {
            if t.starts_with(')') {
                in_block = false;
                continue;
            }
            if let Some(r) = parse_replace(t, module) {
                return r;
            }
            continue;
        }
        if t.starts_with("replace (") {
            in_block = true;
            continue;
        }
        if let Some(rest) = t.strip_prefix("replace ") {
            if let Some(r) = parse_replace(rest, module) {
                return r;
            }
        }
    }
    Replace::None
}

fn parse_replace(rest: &str, module: &str) -> Option<Replace> {
    let (left, right) = rest.split_once("=>")?;
    if left.split_whitespace().next() != Some(module) {
        return None;
    }
    // Target is either `<module> vX.Y.Z` or a local path / other source.
    let last = right.split_whitespace().last().unwrap_or("");
    if last.starts_with('v') && last.len() > 1 {
        Some(Replace::Version(last.to_string()))
    } else {
        Some(Replace::Path)
    }
}

// ---------------------------------------------------------------------------
// Elixir
// ---------------------------------------------------------------------------

mod elixir {
    use super::*;

    const APP: &str = "stellar_sdk";

    pub(crate) fn scan(ctx: &FileCtx) -> Vec<Finding> {
        let (found, unsupported) = find_mix_deps(&ctx.content);
        if unsupported {
            ctx.mark_unsupported_error("unintelligible or unsupported `:stellar_sdk` declaration");
        }
        let Some((line_no, declared)) = found else {
            return Vec::new();
        };
        let raw = ctx.lines[line_no - 1].clone();
        let resolved = mix_lock_version(ctx);
        let (ver, provenance) = effective(&declared, &resolved);
        // No verified Protocol 30 release for the Elixir SDK.
        vec![unknown_finding(
            ctx, line_no, &raw, APP, &ver, provenance, None,
        )]
    }

    /// Blank out `#` comments (outside strings), preserving offsets/lines.
    fn strip_comments(content: &str) -> String {
        let mut out = String::with_capacity(content.len());
        let mut in_str = false;
        let mut escaped = false;
        let mut comment = false;
        for c in content.chars() {
            if comment {
                if c == '\n' {
                    comment = false;
                    out.push(c);
                } else {
                    out.push(' ');
                }
            } else if in_str {
                out.push(c);
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    in_str = false;
                }
            } else if c == '#' {
                comment = true;
                out.push(' ');
            } else {
                in_str = c == '"';
                out.push(c);
            }
        }
        out
    }

    /// Dependency tuples `{:stellar_sdk, …}`, across lines and whitespace
    /// (`{:stellar_sdk,\n "~> 0.23", only: :dev}`). A quoted requirement or
    /// a git/path source is understood; a variable/attribute/call in the
    /// requirement position, or a bare tuple, is explicit unsupported.
    /// A bare `:stellar_sdk` atom elsewhere (`extra_applications`) is not a
    /// dependency declaration and never an error.
    fn find_mix_deps(content: &str) -> (Option<(usize, String)>, bool) {
        let text = strip_comments(content);
        let needle = format!(":{APP}");
        let mut found = None;
        let mut unsupported = false;
        let mut from = 0usize;
        while let Some(pos) = text[from..].find(&needle) {
            let p = from + pos;
            from = p + needle.len();
            let after = &text[p + needle.len()..];
            if after
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                continue;
            }
            // Must open a tuple: `{` then only whitespace before the atom.
            if !text[..p].trim_end().ends_with('{') {
                continue;
            }
            let line_no = text[..p].matches('\n').count() + 1;
            let Some(rest) = after.trim_start().strip_prefix(',') else {
                unsupported = true;
                continue;
            };
            let rest = rest.trim_start();
            if is_mix_source_dep(rest) {
                found.get_or_insert((line_no, String::new()));
            } else if let Some(v) = rest
                .strip_prefix('"')
                .and_then(|r| r.split('"').next().filter(|v| !v.trim().is_empty()))
            {
                found.get_or_insert((line_no, v.to_string()));
            } else {
                unsupported = true;
            }
        }
        (found, unsupported)
    }

    fn mix_lock_version(ctx: &FileCtx) -> Option<String> {
        let content = sibling(ctx, "mix.lock")?;
        for line in content.lines() {
            if !(line.contains(&format!(":{APP}")) || line.contains(&format!("\"{APP}\""))) {
                continue;
            }
            // git/path entries (`{:git, "url", ...}` / `{:path, "..."}`) have no
            // hex version to report.
            if let Some(entry) = line.find(['{', '"']) {
                let entry = &line[entry..];
                if entry.starts_with("{:git") || entry.starts_with("{:path") {
                    return Some(String::new());
                }
            }
            if let Some(pos) = line.find(&format!(":{APP}")) {
                let rest = &line[pos + APP.len() + 1..];
                if let Some(v) = quoted_after(rest) {
                    if !v.is_empty() {
                        return Some(v);
                    }
                }
            }
        }
        None
    }
}

/// True when an Elixir dependency requirement is a source (git/path/branch/tag)
/// reference with no version.
fn is_mix_source_dep(rest: &str) -> bool {
    let r = rest.trim_start();
    [
        "github:", "git:", "path:", "github ", "git ", "path ", "branch:", "tag:", "ref:",
    ]
    .iter()
    .any(|p| r.starts_with(p))
}

// ---------------------------------------------------------------------------
// Shared unknown-status finding
// ---------------------------------------------------------------------------

fn unknown_finding(
    ctx: &FileCtx,
    line_no: usize,
    raw: &str,
    key: &str,
    ver: &str,
    provenance: &str,
    extra_limitations: Option<&str>,
) -> Finding {
    let shown = if ver.is_empty() {
        "version not determinable".to_string()
    } else {
        format!("version {ver}")
    };
    let base_limitations =
        "Manual review: no verified Protocol 30 verdict is available for this version or resolution.";
    let limitations = match extra_limitations {
        Some(extra) => format!("{base_limitations} {extra}"),
        None => base_limitations.to_string(),
    };
    finding(
        ctx,
        line_no,
        raw,
        format!(
            "`{key}` detected ({shown}, {provenance}), but no verified Protocol 30 (CAP-84/CAP-88) verdict could be established for this version or resolution. Readiness cannot be asserted from the version alone; verify against the SDK's Protocol 30 support."
        ),
        "Confirm the SDK's Protocol 30 (CAP-84 W addresses, CAP-88 ledger header) support against its release notes before relying on it.".to_string(),
        Severity::Low,
        Confidence::Low,
        Kind::ManualReview,
        &[UPGRADE_GUIDE, JS_RELEASE, GO_RELEASE, PY_CHANGELOG, ELIXIR_RELEASES],
        &limitations,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::FileCtx;

    fn ctx(file: &str, src: &str) -> FileCtx {
        FileCtx::from_source(file, src)
    }

    // ---- JS ----

    #[test]
    fn js_ready_versions_are_not_flagged() {
        for src in [
            "{\"dependencies\":{\"@stellar/stellar-sdk\":\"17.3.0\"}}",
            "{\"dependencies\":{\"@stellar/stellar-sdk\":\"^17.3.0\"}}",
        ] {
            assert!(js::scan(&ctx("package.json", src)).is_empty(), "src: {src}");
        }
    }

    #[test]
    fn js_old_version_is_medium_static() {
        let f = js::scan(&ctx(
            "package.json",
            "{\"dependencies\":{\"@stellar/stellar-sdk\":\"16.3.1\"}}",
        ));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].kind, Kind::Static);
        assert!(f[0].explanation.contains("16.3.1"));
    }

    #[test]
    fn js_protocol28_line_is_predates() {
        // v17.0.0 is "Protocol 28", not Protocol 30.
        let f = js::scan(&ctx(
            "package.json",
            "{\"dependencies\":{\"@stellar/stellar-sdk\":\"17.0.0\"}}",
        ));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn js_legacy_package_name_detected() {
        let f = js::scan(&ctx(
            "package.json",
            "{\"dependencies\":{\"stellar-sdk\":\"15.0.0\"}}",
        ));
        assert_eq!(f.len(), 1);
        assert!(f[0].explanation.contains("stellar-sdk"));
    }

    #[test]
    fn js_non_dependency_mentions_ignored() {
        // Real JSON, dependency sections only (pre-audit text scan flagged
        // `bin` entries and any quoted mention).
        let src = "{\"description\":\"@stellar/stellar-sdk 16.0.0\",\"bin\":{\"@stellar/stellar-sdk\":\"./cli.js\"},\"scripts\":{\"x\":\"stellar-sdk\"},\"dependencies\":{\"@stellar/stellar-sdk\":\"17.3.0\"}}";
        assert!(js::scan(&ctx("package.json", src)).is_empty());
        let bin_only = "{\"name\":\"@stellar/stellar-sdk\",\"version\":\"17.5.0\",\"bin\":{\"@stellar/stellar-sdk\":\"./cli.js\"}}";
        assert!(js::scan(&ctx("package.json", bin_only)).is_empty());
    }

    #[test]
    fn js_16_4_0_is_not_ready_and_16_4_1_is_manual_review() {
        let f = js::scan(&ctx(
            "package.json",
            "{\"dependencies\":{\"@stellar/stellar-sdk\":\"16.4.0\"}}",
        ));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].kind, Kind::Static);
        let f = js::scan(&ctx(
            "package.json",
            "{\"dependencies\":{\"@stellar/stellar-sdk\":\"16.4.1\"}}",
        ));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, Kind::ManualReview);
    }

    #[test]
    fn js_npm_aliases_are_resolved_to_the_real_package() {
        let ready = "{\"dependencies\":{\"stellar-new\":\"npm:@stellar/stellar-sdk@17.3.0\"}}";
        assert!(js::scan(&ctx("package.json", ready)).is_empty());
        let old = "{\"dependencies\":{\"stellar-old\":\"npm:@stellar/stellar-sdk@16.3.1\"}}";
        let f = js::scan(&ctx("package.json", old));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn js_legacy_soroban_client_is_flagged() {
        let f = js::scan(&ctx(
            "package.json",
            "{\"dependencies\":{\"soroban-client\":\"1.0.0-beta.2\"}}",
        ));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[0].explanation.contains("obsolete"));
    }

    #[test]
    fn deno_lock_resolved_sdk_is_flagged() {
        let src = "{\"version\":\"3\",\"npm\":{\"specifiers\":{\"npm:@stellar/stellar-sdk@^17\":\"@stellar/stellar-sdk@17.0.1\"},\"packages\":{\"@stellar/stellar-sdk@17.0.1\":{}}}}";
        let f = js::scan_deno_lock(&ctx("deno.lock", src));
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].explanation.contains("17.0.1"));
        let ready = "{\"npm\":{\"specifiers\":{\"npm:@stellar/stellar-sdk@^17\":\"@stellar/stellar-sdk@17.3.0\"}}}";
        assert!(js::scan_deno_lock(&ctx("deno.lock", ready)).is_empty());
    }

    // ---- Python ----

    #[test]
    fn python_dependency_is_manual_review_not_defect() {
        for (file, src) in [
            ("requirements.txt", "stellar-sdk==16.1.1\n"),
            ("requirements.txt", "stellar-sdk>=16.4.0\n"),
            (
                "requirements.txt",
                "stellar-sdk==16.1.1; python_version >= \"3.9\"\n",
            ),
            (
                "pyproject.toml",
                "[project]\ndependencies = [\"stellar-sdk>=16.0.0\"]\n",
            ),
            (
                "pyproject.toml",
                "[tool.poetry.dependencies]\nstellar-sdk = \"^16.1\"\n",
            ),
        ] {
            let f = python::scan(&ctx(file, src));
            assert_eq!(f.len(), 1, "file={file} src: {src}");
            assert_eq!(f[0].kind, Kind::ManualReview);
            assert_eq!(f[0].severity, Severity::Low);
        }
    }

    #[test]
    fn python_project_name_is_not_a_dependency() {
        // A project/package *name* containing the substring must not be flagged.
        for src in [
            "[project]\nname = \"my-stellar-sdk-app\"\nversion = \"0.1.0\"\n",
            "[project]\nname = \"stellar-sdk\"\n",
            "[project]\ndependencies = [\"my-stellar-sdk-app>=1.0\"]\n",
        ] {
            assert!(
                python::scan(&ctx("pyproject.toml", src)).is_empty(),
                "must not flag a name: {src}"
            );
        }
        // A valid dependency in the same file is still detected.
        let src =
            "[project]\nname = \"my-stellar-sdk-app\"\ndependencies = [\"stellar-sdk>=16.0.0\"]\n";
        let f = python::scan(&ctx("pyproject.toml", src));
        assert_eq!(f.len(), 1, "valid dep must still be detected");
    }

    #[test]
    fn python_comment_ignored() {
        let src = "# stellar-sdk==16.0.0\nstellar-sdk==16.1.1\n";
        let f = python::scan(&ctx("requirements.txt", src));
        assert_eq!(f.len(), 1);
        assert!(f[0]
            .snippet
            .as_deref()
            .unwrap_or_default()
            .contains("stellar-sdk==16.1.1"));
    }

    // ---- Go ----

    #[test]
    fn go_ready_version_not_flagged() {
        let src = "module example\n\ngo 1.25\n\nrequire github.com/stellar/go-stellar-sdk v0.8.0\n";
        assert!(go::scan(&ctx("go.mod", src)).is_empty());
    }

    #[test]
    fn go_old_version_is_medium_static() {
        let src = "module example\n\ngo 1.25\n\nrequire github.com/stellar/go-stellar-sdk v0.7.3\n";
        let f = go::scan(&ctx("go.mod", src));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].kind, Kind::Static);
        assert!(f[0].explanation.contains("v0.7.3"));
    }

    #[test]
    fn go_indirect_require_detected() {
        let src = "require (\n\tgithub.com/stellar/go-stellar-sdk v0.7.3 // indirect\n)\n";
        let f = go::scan(&ctx("go.mod", src));
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn go_comment_ignored() {
        let src = "// github.com/stellar/go-stellar-sdk v0.7.3\nrequire github.com/stellar/go-stellar-sdk v0.8.0\n";
        assert!(go::scan(&ctx("go.mod", src)).is_empty());
    }

    // ---- Elixir ----

    #[test]
    fn elixir_dependency_is_manual_review() {
        let src = "defp deps do\n  [\n    {:stellar_sdk, \"~> 0.23\"},\n  ]\nend\n";
        let f = elixir::scan(&ctx("mix.exs", src));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, Kind::ManualReview);
        assert_eq!(f[0].severity, Severity::Low);
    }

    #[test]
    fn elixir_comment_ignored() {
        let src = "# {:stellar_sdk, \"~> 0.22\"}\n{:stellar_sdk, \"~> 0.23\"}\n";
        let f = elixir::scan(&ctx("mix.exs", src));
        assert_eq!(f.len(), 1);
    }

    // ---- helpers ----

    #[test]
    fn parse_major_minor_handles_v_prefix() {
        assert_eq!(parse_major_minor("v0.8.0"), Some((0, 8)));
        assert_eq!(parse_major_minor("17.3.0-rc.1"), Some((17, 3)));
        assert_eq!(parse_major_minor("not-a-version"), None);
    }

    #[test]
    fn is_exact_pin_distinguishes_ranges() {
        assert!(is_exact_pin("16.4.1"));
        assert!(is_exact_pin("0.8.0"));
        assert!(!is_exact_pin("^17.3.0"));
        assert!(!is_exact_pin(">=16.0.0"));
        assert!(!is_exact_pin(""));
    }

    #[test]
    fn version_in_line_json_and_toml() {
        assert_eq!(
            version_in_line("  \"version\": \"17.3.0\",").as_deref(),
            Some("17.3.0")
        );
        assert_eq!(
            version_in_line("version = \"16.1.1\"").as_deref(),
            Some("16.1.1")
        );
    }

    #[test]
    fn lock_version_finds_marker() {
        let lock = "[[package]]\nname = \"stellar-sdk\"\nversion = \"16.1.1\"\n";
        assert_eq!(lock_version(lock, "stellar-sdk").as_deref(), Some("16.1.1"));
    }

    #[test]
    fn js_readiness_thresholds() {
        // 16.4.0 throws on muxed contract addresses (its own release notes).
        assert_eq!(
            js_readiness("16.4.0"),
            Readiness::Predates { first: JS_FIRST }
        );
        assert_eq!(js_readiness("16.4.1"), Readiness::Unknown);
        assert_eq!(
            js_readiness("16.3.1"),
            Readiness::Predates { first: JS_FIRST }
        );
        assert_eq!(js_readiness("17.3.0"), Readiness::Ready);
        assert_eq!(
            js_readiness("17.0.0"),
            Readiness::Predates { first: JS_FIRST }
        );
        assert_eq!(js_readiness("18.0.0"), Readiness::Unknown);
    }

    #[test]
    fn go_readiness_thresholds() {
        assert_eq!(go_readiness("0.8.0"), Readiness::Ready);
        assert_eq!(
            go_readiness("0.7.3"),
            Readiness::Predates { first: GO_FIRST }
        );
        assert_eq!(go_readiness("1.0.0"), Readiness::Unknown);
    }

    #[test]
    fn go_replace_with_version_is_used() {
        let src = "module m\n\ngo 1.25\n\nrequire github.com/stellar/go-stellar-sdk v0.7.3\n\nreplace github.com/stellar/go-stellar-sdk => github.com/stellar/go-stellar-sdk v0.9.0\n";
        assert!(
            go::scan(&ctx("go.mod", src)).is_empty(),
            "replace to v0.9.0 must be Ready"
        );
    }

    #[test]
    fn go_replace_block_with_version_is_used() {
        let src = "module m\n\ngo 1.25\n\nrequire github.com/stellar/go-stellar-sdk v0.7.3\n\nreplace (\n\tgithub.com/stellar/go-stellar-sdk => github.com/stellar/go-stellar-sdk v0.9.0\n)\n";
        assert!(go::scan(&ctx("go.mod", src)).is_empty());
    }

    #[test]
    fn go_replace_to_path_is_unknown() {
        let src = "module m\n\ngo 1.25\n\nrequire github.com/stellar/go-stellar-sdk v0.7.3\n\nreplace github.com/stellar/go-stellar-sdk => ../local/sdk\n";
        let f = go::scan(&ctx("go.mod", src));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, Kind::ManualReview);
    }

    #[test]
    fn go_pseudo_version_is_unknown() {
        let src = "module m\n\ngo 1.25\n\nrequire github.com/stellar/go-stellar-sdk v0.0.0-20260101000000-abcdef123456\n";
        let f = go::scan(&ctx("go.mod", src));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, Kind::ManualReview);
    }

    #[test]
    fn go_monorepo_module_is_manual_review() {
        let src = "module m\n\ngo 1.25\n\nrequire github.com/stellar/go v0.0.0-20260101000000-abcdef123456\n";
        let f = go::scan(&ctx("go.mod", src));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, Kind::ManualReview);
        assert!(f[0].explanation.contains("github.com/stellar/go"));
    }

    #[test]
    fn go_require_block_detected() {
        let src =
            "module m\n\ngo 1.25\n\nrequire (\n\tgithub.com/stellar/go-stellar-sdk v0.7.3\n)\n";
        let f = go::scan(&ctx("go.mod", src));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn go_alt_module_not_confused_with_sdk() {
        // A require of go-stellar-sdk must not also produce an alt-module finding.
        let src = "module m\n\ngo 1.25\n\nrequire github.com/stellar/go-stellar-sdk v0.7.3\n";
        let f = go::scan(&ctx("go.mod", src));
        assert_eq!(
            f.len(),
            1,
            "only the SDK module, not the monorepo path: {f:?}"
        );
    }

    #[test]
    fn js_nested_object_extracts_version() {
        let ready =
            "{ \"dependencies\": { \"@stellar/stellar-sdk\": { \"version\": \"17.3.0\" } } }\n";
        assert!(js::scan(&ctx("package.json", ready)).is_empty());
        let old =
            "{ \"dependencies\": { \"@stellar/stellar-sdk\": { \"version\": \"16.3.1\" } } }\n";
        let f = js::scan(&ctx("package.json", old));
        assert_eq!(f.len(), 1);
        assert!(
            f[0].explanation.contains("16.3.1"),
            "must cite the nested version: {f:?}"
        );
    }

    #[test]
    fn elixir_git_dep_has_no_version() {
        let src = "defp deps do\n  [\n    {:stellar_sdk, github: \"kommitters/stellar_sdk\"},\n  ]\nend\n";
        let f = elixir::scan(&ctx("mix.exs", src));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, Kind::ManualReview);
        assert!(
            !f[0].explanation.contains("kommitters/stellar_sdk"),
            "must not show a URL as the version"
        );
    }

    #[test]
    fn elixir_hex_dep_version_kept() {
        let src = "defp deps do\n  [\n    {:stellar_sdk, \"~> 0.23\"},\n  ]\nend\n";
        let f = elixir::scan(&ctx("mix.exs", src));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, Kind::ManualReview);
    }

    #[test]
    fn is_prerelease_detects_suffix() {
        assert!(is_prerelease("17.3.0-rc.1"));
        assert!(is_prerelease("16.3.0-rc.1"));
        assert!(is_prerelease("v0.8.0-rc.1"));
        assert!(is_prerelease("^17.3.0-rc.1"));
        assert!(!is_prerelease("17.3.0"));
        assert!(!is_prerelease("16.4.0"));
        assert!(!is_prerelease("0.8.0"));
    }

    #[test]
    fn js_prerelease_is_not_ready() {
        // At the threshold: prerelease must be Unknown, not Ready.
        let at = js::scan(&ctx(
            "package.json",
            "{\"dependencies\":{\"@stellar/stellar-sdk\":\"17.3.0-rc.1\"}}",
        ));
        assert_eq!(at.len(), 1, "prerelease must not be silently Ready: {at:?}");
        assert_eq!(at[0].kind, Kind::ManualReview);
        assert_eq!(at[0].severity, Severity::Low);

        // Below the threshold: also Unknown (no inference from the number).
        let below = js::scan(&ctx(
            "package.json",
            "{\"dependencies\":{\"@stellar/stellar-sdk\":\"16.3.0-rc.1\"}}",
        ));
        assert_eq!(below.len(), 1);
        assert_eq!(below[0].kind, Kind::ManualReview);

        // A prerelease resolved in the lockfile is also Unknown.
        // (covered end-to-end by the js_prerelease fixture)
    }

    #[test]
    fn js_prerelease_range_constraint_is_not_ready() {
        let f = js::scan(&ctx(
            "package.json",
            "{\"dependencies\":{\"@stellar/stellar-sdk\":\"^17.3.0-rc.1\"}}",
        ));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, Kind::ManualReview);
    }

    #[test]
    fn js_stable_threshold_unchanged() {
        // Stable behaviour must not change.
        assert!(js::scan(&ctx(
            "package.json",
            "{\"dependencies\":{\"@stellar/stellar-sdk\":\"17.3.0\"}}",
        ))
        .is_empty());
        let old = js::scan(&ctx(
            "package.json",
            "{\"dependencies\":{\"@stellar/stellar-sdk\":\"16.3.1\"}}",
        ));
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].severity, Severity::Medium);
    }

    #[test]
    fn go_prerelease_is_unknown() {
        let f = go::scan(&ctx(
            "go.mod",
            "module m\n\ngo 1.25\n\nrequire github.com/stellar/go-stellar-sdk v0.8.0-rc.1\n",
        ));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, Kind::ManualReview);
        // Stable threshold unchanged.
        assert!(go::scan(&ctx(
            "go.mod",
            "module m\n\ngo 1.25\n\nrequire github.com/stellar/go-stellar-sdk v0.8.0\n",
        ))
        .is_empty());
    }

    // ---- constraint evaluation / unintelligible declarations ----

    fn js_constraint(c: &str) -> (Vec<Finding>, FileCtx) {
        let src = format!(
            "{{\"dependencies\":{{\"@stellar/stellar-sdk\":{}}}}}\n",
            serde_json::to_string(c).unwrap()
        );
        let c = ctx("package.json", &src);
        let f = js::scan(&c);
        (f, c)
    }

    #[test]
    fn js_constraint_every_alternative_must_be_ready() {
        for c in [
            "17.3.0",
            "=v17.3.0",
            "^17.3.0",
            "~17.3.0",
            "17.3.x",
            "17.3",
            ">=17.3.0 <18.0.0",
            ">= 17.3.0 < 18",
            ">17.3.0 <=17.9.0",
            "17.3.0 || 17.4.0",
            "^17.3.0 || ~17.5.0",
            "17.3.0 - 17.5.0",
        ] {
            let (f, c2) = js_constraint(c);
            assert!(
                f.is_empty() && c2.assessment_errors().is_empty(),
                "{c}: {f:?} {:?}",
                c2.assessment_errors()
            );
        }
        // Evaluable, but admits versions outside the verified line: a
        // finding, never clean and never an error. The first case is the
        // false-clean this fixes (only the first alternative was read).
        for c in [
            "17.3.0 || 12.0.0",
            "12.0.0 || 17.3.0",
            "^17.3.0 || ^16.0.0",
            "*",
            "x",
            "17.x",
            "17",
            ">=17.3.0",
            "<18",
            "^17.2.0",
            ">=17.3.0 <19.0.0",
            "17.3.0 - 18.0.0",
            ">17.3",
            "^17.3.0-rc.1",
        ] {
            let (f, c2) = js_constraint(c);
            assert_eq!(f.len(), 1, "{c} must not be clean");
            assert_eq!(f[0].kind, Kind::ManualReview, "{c}");
            assert!(c2.assessment_errors().is_empty(), "{c}");
        }
    }

    #[test]
    fn js_unsupported_or_invalid_constraint_is_error_not_clean() {
        for c in [
            "latest",
            "git+https://github.com/stellar/js-stellar-sdk.git",
            "file:../sdk",
            "workspace:*",
            "catalog:",
            "17.3.0 || garbage",
            "17.3.0 ||",
            ">=17.3.0 <17.3.0",
            ">=17.3.0 <17.0.0",
            "17.3.0abc",
            "=>17.3.0",
            "^",
            "",
            "17.3.0,",
            "1.2.3.4",
        ] {
            let (f, c2) = js_constraint(c);
            assert!(f.is_empty(), "{c}: {f:?}");
            assert!(!c2.assessment_errors().is_empty(), "{c} must error");
            assert!(c2.baseline_protected(), "{c}");
        }
        // Non-Stellar specifiers, however written, are not our error.
        let src = "{\"dependencies\":{\"react\":\"latest\",\"lodash\":\"git+https://x/y.git\",\"@stellar/stellar-sdk\":\"^17.3.0\"}}\n";
        let c = ctx("package.json", src);
        assert!(js::scan(&c).is_empty());
        assert!(
            c.assessment_errors().is_empty(),
            "{:?}",
            c.assessment_errors()
        );
    }

    #[test]
    fn python_multiline_and_common_forms_are_detected() {
        for src in [
            "[project]\nname = \"app\"\ndependencies = [\n  \"requests>=2\", # http\n  \"stellar-sdk>=10\",\n]\n",
            "[project]\ndependencies = [\n    'Stellar_SDK[dev] >= 10, <11',\n]\n",
            "[project.optional-dependencies]\ntest = [\n  \"stellar-sdk\",\n]\n",
            "[dependency-groups]\ndev = [{include-group = \"test\"}, \"stellar-sdk~=10.0\"]\ntest = []\n",
            "[build-system]\nrequires = [\n  \"stellar-sdk>=10\",\n]\n",
            "[tool.poetry.dependencies.stellar-sdk]\nversion = \"^10.0\"\n",
            "[tool.poetry.group.dev.dependencies]\nstellar-sdk = { version = \"^10\", extras = [\"dev\"] }\n",
            "[tool.poetry.dependencies]\nstellar-sdk = [{version = \"^10\", python = \"<3.12\"}, {version = \"^11\"}]\n",
            "[tool.poetry.dependencies]\nstellar-sdk = { git = \"https://example.com/sdk.git\" }\n",
            "[tool.hatch.envs.default]\ndependencies = [\n  \"stellar-sdk @ https://example.com/sdk.whl\",\n]\n",
        ] {
            let c = ctx("pyproject.toml", src);
            let f = python::scan(&c);
            assert_eq!(f.len(), 1, "{src}");
            assert!(c.assessment_errors().is_empty(), "{src}: {:?}", c.assessment_errors());
        }
        // Line attribution lands on the multiline element itself.
        let src = "[project]\ndependencies = [\n  \"requests>=2\",\n  \"stellar-sdk>=10\",\n]\n";
        let f = python::scan(&ctx("pyproject.toml", src));
        assert_eq!(f[0].line, Some(4), "{f:?}");
        for src in [
            "stellar_sdk==10.0.0\n",
            "-e git+https://example.com/sdk.git#egg=stellar-sdk\n",
            "stellar-sdk==10.0.0 \\\n    --hash=sha256:abc\n",
            "  stellar-sdk [dev] >=10 ; python_version >= \"3.9\"  # sdk\n",
        ] {
            let c = ctx("requirements.txt", src);
            assert_eq!(python::scan(&c).len(), 1, "{src}");
            assert!(c.assessment_errors().is_empty(), "{src}");
        }
    }

    #[test]
    fn python_unintelligible_stellar_is_error_others_are_not() {
        for (file, src) in [
            (
                "pyproject.toml",
                "[project]\ndependencies = [\"stellar-sdk>=\"]\n",
            ),
            (
                "pyproject.toml",
                "[project]\ndependencies = [\"stellar-sdk wrapper\"]\n",
            ),
            (
                "pyproject.toml",
                "[tool.poetry.dependencies]\nstellar-sdk = 123\n",
            ),
            (
                "pyproject.toml",
                "[tool.poetry.dependencies]\nstellar-sdk = {}\n",
            ),
            (
                "pyproject.toml",
                "[project]\ndependencies = \"stellar-sdk>=10\"\n",
            ),
            ("requirements.txt", "stellar-sdk>>10\n"),
        ] {
            let c = ctx(file, src);
            assert!(python::scan(&c).is_empty(), "{src}");
            assert!(!c.assessment_errors().is_empty(), "{src} must error");
            assert!(c.baseline_protected(), "{src}");
        }
        // Ordinary manifests: mentions and odd non-Stellar declarations.
        let src = "[project]\nname = \"app\"\ndescription = \"stellar-sdk wrapper\"\nkeywords = [\"stellar-sdk\"]\ndependencies = [\n  \"requests>=\",\n]\n[tool.lint]\nignore = [\"stellar-sdk\"]\n";
        let c = ctx("pyproject.toml", src);
        assert!(python::scan(&c).is_empty());
        assert!(
            c.assessment_errors().is_empty(),
            "{:?}",
            c.assessment_errors()
        );
        assert!(!c.baseline_protected());
    }

    #[test]
    fn go_unintelligible_stellar_is_error_others_are_not() {
        for src in [
            "module m\nrequire github.com/stellar/go-stellar-sdk\n",
            "module m\nrequire (\n\tgithub.com/stellar/go-stellar-sdk latest\n)\n",
            "module m\nreplace github.com/stellar/go-stellar-sdk => ../sdk\n",
            "module m\nrequire github.com/stellar/go-stellar-sdk/v2 v2.0.0\n",
        ] {
            let c = ctx("go.mod", src);
            assert!(go::scan(&c).is_empty(), "{src}");
            assert!(!c.assessment_errors().is_empty(), "{src} must error");
            assert!(c.baseline_protected(), "{src}");
        }
        // Exclude-only, comments, own module, odd non-Stellar lines: clean.
        let src = "module example.com/m\n\ngo 1.25\n\nexclude github.com/stellar/go-stellar-sdk v0.7.0\n// require github.com/stellar/go-stellar-sdk v0.7.0\nrequire example.com/other\n";
        let c = ctx("go.mod", src);
        assert!(go::scan(&c).is_empty());
        assert!(
            c.assessment_errors().is_empty(),
            "{:?}",
            c.assessment_errors()
        );
        // A versioned replace left side still resolves.
        let src = "module m\nrequire github.com/stellar/go-stellar-sdk v0.7.3\nreplace github.com/stellar/go-stellar-sdk v0.7.3 => github.com/stellar/go-stellar-sdk v0.9.0\n";
        assert!(go::scan(&ctx("go.mod", src)).is_empty());
    }

    #[test]
    fn elixir_multiline_detected_unintelligible_is_error() {
        for src in [
            "defp deps do\n  [\n    {:stellar_sdk,\n     \"~> 0.23\",\n     only: :dev},\n  ]\nend\n",
            "defp deps do [{ :stellar_sdk ,\n  github: \"kommitters/stellar_sdk\"}] end\n",
        ] {
            let c = ctx("mix.exs", src);
            assert_eq!(elixir::scan(&c).len(), 1, "{src}");
            assert!(c.assessment_errors().is_empty(), "{src}");
        }
        for src in [
            "defp deps do [{:stellar_sdk, @stellar_version}] end\n",
            "defp deps do [{:stellar_sdk}] end\n",
            "defp deps do [{:stellar_sdk, version()}] end\n",
        ] {
            let c = ctx("mix.exs", src);
            assert!(elixir::scan(&c).is_empty(), "{src}");
            assert!(!c.assessment_errors().is_empty(), "{src} must error");
            assert!(c.baseline_protected(), "{src}");
        }
        // Bare atom, comment, and non-Stellar variable deps: clean.
        let src = "# {:stellar_sdk, @v}\ndef application, do: [extra_applications: [:logger, :stellar_sdk]]\ndefp deps do [{:jason, @jason_version}] end\n";
        let c = ctx("mix.exs", src);
        assert!(elixir::scan(&c).is_empty());
        assert!(
            c.assessment_errors().is_empty(),
            "{:?}",
            c.assessment_errors()
        );
    }

    fn js_readiness(ver: &str) -> Readiness {
        js::readiness(ver)
    }

    fn go_readiness(ver: &str) -> Readiness {
        match parse_major_minor(ver) {
            Some((0, m)) if m >= 8 => Readiness::Ready,
            Some((0, _)) => Readiness::Predates { first: GO_FIRST },
            _ => Readiness::Unknown,
        }
    }
}
