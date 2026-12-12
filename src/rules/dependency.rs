//! SUR-1002 — SDK / XDR dependency readiness under Protocol 30.
//!
//! Evidence policy (from the Bell upgrade guide + CAP-84/88):
//! - `stellar-xdr` < 30 cannot decode Protocol 30 ledgers (CAP-88 adds new
//!   StellarValue union arms; XDR decoding fails on unknown arms). A **resolved**
//!   older version is a genuine decoder risk -> High/Static.
//! - `soroban-sdk` < 30 is NOT a contract-compatibility break: existing Soroban
//!   contracts keep working unchanged. A rebuild is required only to adopt
//!   CAP-87 (ML-DSA) or to accept muxed contract addresses (CAP-84). Reported as
//!   a manual-review note, not a defect.
//! - The **resolved** version (from the nearest `Cargo.lock`) is authoritative:
//!   a manifest that declares `stellar-xdr = "30.0.0"` but whose lockfile still
//!   resolves `28.0.1` is flagged (stale lockfile), and a version range is
//!   resolved by the lockfile instead of being left ambiguous.
//! - If no lockfile is available, ranges and git/path/workspace deps are manual
//!   review (uncertainty is reported, not guessed).
//! - Other ecosystems: presence only, manual review (no verified minimum).

use std::path::Path;

use crate::report::{Confidence, Finding, Kind, Severity};
use crate::rules::{cargo_major_version, Rule};
use crate::scan::FileCtx;

pub struct DependencyRule;

const MIN_PROTOCOL: u32 = 30;

impl Rule for DependencyRule {
    fn id(&self) -> &'static str {
        "SUR-1002"
    }
    fn title(&self) -> &'static str {
        "Stellar SDK/XDR dependency predates Protocol 30"
    }
    fn description(&self) -> &'static str {
        "Flags Stellar SDK/XDR dependencies whose resolved (lockfile) or declared version lacks Protocol 30 (CAP-84/CAP-88) definitions. Covers Rust (stellar-xdr/soroban-sdk) plus JS/TS, Python, Go and Elixir SDKs; only stellar-xdr is pinned as a definite break, other cases are Medium/manual-review."
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn kind(&self) -> Kind {
        Kind::Static
    }
    fn protocol(&self) -> &'static str {
        "30"
    }
    fn cap(&self) -> &'static str {
        "CAP-84, CAP-88"
    }
    fn limitations(&self) -> Option<&'static str> {
        Some("Rust manifests and Cargo.lock are parsed as TOML: every declaration (normal/dev/build/workspace/target, table/inline/renamed/workspace-field forms) is read. Lockfile resolution is per package from its dependency edges where the package is in the lockfile; a range/unresolvable declaration resolving to a mixture with an old copy is ambiguous manual review (never first-wins), a declaration at/above 30 is flagged stale only when every resolved copy is old, transitive-only old stellar-xdr is Low/manual-review, dev/build copies are Low/manual-review, a workspace-ancestor lockfile wins over a stale nested one, and lockfile search never leaves the scan root. Excluded workspace members and patch/replace sections are not modelled; Rust prereleases are thresholded on major only. JS/TS package.json (dependencies/devDependencies/optionalDependencies, npm aliases, obsolete soroban-client), deno.lock, Python, Go and Elixir are checked as documented in docs/RULES.md; package-lock.json is parsed as JSON while yarn/pnpm and Python/Elixir lockfiles are text scans. A manifest range is never treated as the resolved version (a JS constraint is Ready only when every || alternative admits only the verified line; unsupported or invalid Stellar SDK constraints and declarations are explicit errors, never clean). JS is Ready only on 17.3+ within major 17: 16.4.0 throws on muxed contract addresses and predates, 16.4.1+/16.5+ and other majors are unverified manual review; Go is Ready only on 0.8+ within 0.x. Python and Elixir had no verified Protocol 30 release in the 2026-10 registry, so they are manual-review. Infrastructure pins (Core/Horizon/RPC/Galexie/CLI, Docker/apt/Terraform) are not scanned. Non-Rust prereleases are never auto-Ready. Findings report the SDK version, not application runtime or on-chain compatibility.")
    }

    fn scan(&self, ctx: &FileCtx) -> Vec<Finding> {
        let name = Path::new(&ctx.rel_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");

        if name == "Cargo.toml" {
            return self.scan_cargo(ctx);
        }
        // JS/TS, Python, Go, Elixir SDK readiness (manifest + lockfile aware).
        crate::rules::dependency_sdk::scan(ctx)
    }
}

/// How the manifest declares a dependency.
enum ManifestReq {
    /// A concrete pin whose major is below Protocol 30.
    PinBelow(u32),
    /// A concrete pin at or above Protocol 30.
    PinAtOrAbove,
    /// A range / compound requirement (cannot be resolved from the manifest).
    Range,
    /// git / path / workspace / no numeric version.
    Unresolvable,
}

impl DependencyRule {
    fn scan_cargo(&self, ctx: &FileCtx) -> Vec<Finding> {
        let mut out = Vec::new();
        let Ok(manifest) = toml::from_str::<toml::Value>(&ctx.content) else {
            // Unparseable manifest: no finding, but baseline refresh must
            // not drop its old entries as if it had been assessed.
            ctx.mark_assessment_error("not valid TOML");
            return out;
        };
        if !valid_cargo_manifest_shape(&manifest) {
            // Valid TOML, but no [package]/[workspace]: not a manifest this
            // scanner understood. Findings below are unchanged; refresh
            // must not drop its old entries.
            ctx.mark_assessment_error("no [package]/[workspace] table");
        }
        validate_cargo_sections(ctx, &manifest);
        let package_name = manifest
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .map(|s| s.to_string());
        // nearest_lockfile validates every consulted lock/ancestor shape.
        let lock_text = nearest_lockfile(ctx);
        let lock = lock_text
            .map(|t| parse_lock_packages(&t))
            .unwrap_or_default();
        let decls = declarations(ctx, &manifest);

        for decl in &decls {
            let token = decl.token.as_str();
            let raw_line = ctx.lines.get(decl.line - 1).cloned().unwrap_or_default();
            let class = classify_manifest(&decl.req);
            let is_xdr = token == "stellar-xdr";
            let versions = resolved_for(&lock, package_name.as_deref(), token);
            let majors: Vec<u32> = versions
                .iter()
                .filter_map(|v| cargo_major_version(v))
                .collect();
            let old = |rule: &Self, ver: Option<&str>, major: u32| -> Finding {
                if decl.kind == DepKind::DevBuild {
                    return manual_note(
                        rule,
                        token,
                        &ctx.rel_path,
                        decl.line,
                        &raw_line,
                        &format!(
                            "{token} {} is older than Protocol 30, but only as a dev/build dependency; production decoding is not asserted to be affected.",
                            ver.map(|v| v.to_string()).unwrap_or_else(|| format!("major {major}"))
                        ),
                    );
                }
                match (is_xdr, ver) {
                    (true, Some(v)) => {
                        lock_high(rule, token, v, &ctx.rel_path, decl.line, &raw_line)
                    }
                    (true, None) => {
                        pin_high(rule, token, major, &ctx.rel_path, decl.line, &raw_line)
                    }
                    (false, Some(v)) => {
                        lock_soroban_note(rule, token, v, &ctx.rel_path, decl.line, &raw_line)
                    }
                    (false, None) => {
                        pin_soroban_note(rule, token, &raw_line, &ctx.rel_path, decl.line)
                    }
                }
            };

            match class {
                // The manifest itself pins an old concrete version.
                ManifestReq::PinBelow(major) => out.push(old(self, None, major)),
                ManifestReq::PinAtOrAbove => {
                    // Stale lockfile only when *every* version this package
                    // resolves is old; another package's old copy, or a
                    // dev-only old copy beside a new one, is not this
                    // declaration's resolution.
                    if !majors.is_empty() && majors.iter().all(|m| *m < MIN_PROTOCOL) {
                        out.push(old(self, versions.first().map(|s| s.as_str()), majors[0]));
                    }
                }
                ManifestReq::Range | ManifestReq::Unresolvable => {
                    if majors.is_empty() {
                        out.push(match class {
                            ManifestReq::Range => range_note(
                                self,
                                token,
                                &decl.req,
                                &ctx.rel_path,
                                decl.line,
                                &raw_line,
                            ),
                            _ => {
                                unresolvable_note(self, token, &ctx.rel_path, decl.line, &raw_line)
                            }
                        });
                    } else if majors.iter().all(|m| *m < MIN_PROTOCOL) {
                        out.push(old(self, versions.first().map(|s| s.as_str()), majors[0]));
                    } else if majors.iter().any(|m| *m < MIN_PROTOCOL) {
                        out.push(manual_note(
                            self,
                            token,
                            &ctx.rel_path,
                            decl.line,
                            &raw_line,
                            &format!(
                                "Cargo.lock resolves more than one {token} version for this package ({}), at least one older than Protocol 30. Which copy decodes ledger data is not statically resolvable.",
                                versions.join(", ")
                            ),
                        ));
                    }
                }
            }
        }

        // Transitive-only stellar-xdr: no direct declaration, but this
        // package's lockfile graph reaches an old copy. Low/manual-review:
        // whether it decodes Protocol 30 ledgers is the dependency's business.
        if !decls.iter().any(|d| d.token == "stellar-xdr") {
            if let Some(name) = &package_name {
                let reachable = reachable_versions(&lock, name, "stellar-xdr");
                let old_versions: Vec<&String> = reachable
                    .iter()
                    .filter(|v| cargo_major_version(v).is_some_and(|m| m < MIN_PROTOCOL))
                    .collect();
                if !old_versions.is_empty() {
                    let line = ctx
                        .lines
                        .iter()
                        .position(|l| l.trim_start().starts_with("name"))
                        .map(|i| i + 1)
                        .unwrap_or(1);
                    let raw = ctx.lines.get(line - 1).cloned().unwrap_or_default();
                    out.push(manual_note(
                        self,
                        "stellar-xdr",
                        &ctx.rel_path,
                        line,
                        &raw,
                        &format!(
                            "Cargo.lock reaches stellar-xdr {} transitively from this package (no direct declaration). Confirm no dependency decodes Protocol 30 ledgers with it.",
                            old_versions
                                .iter()
                                .map(|v| v.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    ));
                }
            }
        }
        out
    }
}

#[derive(PartialEq, Clone, Copy)]
enum DepKind {
    Normal,
    DevBuild,
    Workspace,
}

struct Decl {
    token: String,
    req: String,
    line: usize,
    kind: DepKind,
}

/// Every stellar-xdr / soroban-sdk declaration in a parsed Cargo.toml:
/// normal, dev, build, `workspace.dependencies`, and target-specific
/// tables, in string, inline-table, `[dependencies.<name>]` table, renamed
/// (`package = ...`) and `dep.workspace = true` forms (all of which the
/// TOML parser normalizes).
fn declarations(ctx: &FileCtx, manifest: &toml::Value) -> Vec<Decl> {
    let mut out = Vec::new();
    let table = |section: &str, kind: DepKind, value: Option<&toml::Value>, out: &mut Vec<Decl>| {
        let Some(map) = value.and_then(|v| v.as_table()) else {
            return;
        };
        for (key, v) in map {
            let token = v
                .get("package")
                .and_then(|p| p.as_str())
                .unwrap_or(key)
                .to_lowercase();
            if token != "stellar-xdr" && token != "soroban-sdk" {
                continue;
            }
            let req = if let Some(s) = v.as_str() {
                s.to_string()
            } else if let Some(s) = v.get("version").and_then(|x| x.as_str()) {
                s.to_string()
            } else {
                "{ git/path/workspace }".to_string()
            };
            out.push(Decl {
                token,
                req,
                line: decl_line(ctx, section, key),
                kind,
            });
        }
    };
    table(
        "dependencies",
        DepKind::Normal,
        manifest.get("dependencies"),
        &mut out,
    );
    table(
        "dev-dependencies",
        DepKind::DevBuild,
        manifest.get("dev-dependencies"),
        &mut out,
    );
    table(
        "build-dependencies",
        DepKind::DevBuild,
        manifest.get("build-dependencies"),
        &mut out,
    );
    table(
        "workspace.dependencies",
        DepKind::Workspace,
        manifest
            .get("workspace")
            .and_then(|w| w.get("dependencies")),
        &mut out,
    );
    if let Some(targets) = manifest.get("target").and_then(|t| t.as_table()) {
        for (cfg, v) in targets {
            table(
                &format!("target.{cfg}.dependencies"),
                DepKind::Normal,
                v.get("dependencies"),
                &mut out,
            );
            table(
                &format!("target.{cfg}.dev-dependencies"),
                DepKind::DevBuild,
                v.get("dev-dependencies"),
                &mut out,
            );
            table(
                &format!("target.{cfg}.build-dependencies"),
                DepKind::DevBuild,
                v.get("build-dependencies"),
                &mut out,
            );
        }
    }
    out
}

/// Line of a declaration: its `[section.key]` header, or the `key = ...`
/// line inside `[section]`. Approximate only for exotic formatting.
fn decl_line(ctx: &FileCtx, section: &str, key: &str) -> usize {
    let norm = |s: &str| s.replace(['\'', '"', ' '], "");
    let want_section = norm(section);
    let want_table = norm(&format!("{section}.{key}"));
    let mut current = String::new();
    let mut fallback = None;
    for (i, line) in ctx.lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') && !t.starts_with("[[") {
            current = norm(&t[1..t.len() - 1]);
            if current == want_table {
                return i + 1;
            }
            continue;
        }
        let name = t
            .split(['=', '.'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        if name == key && t.contains('=') {
            if current == want_section {
                return i + 1;
            }
            fallback.get_or_insert(i + 1);
        }
    }
    fallback.unwrap_or(1)
}

struct LockPkg {
    name: String,
    version: String,
    deps: Vec<(String, Option<String>)>,
}

/// Dependency sections this scanner reads must be tables when present.
/// An array/string/scalar section is a manifest error, never silently
/// "no dependencies"; valid sibling sections are still scanned.
fn validate_cargo_sections(ctx: &FileCtx, m: &toml::Value) {
    let check = |name: &str, v: Option<&toml::Value>| {
        if v.is_some_and(|x| x.as_table().is_none()) {
            ctx.mark_assessment_error(&format!("{name} is not a table"));
        }
    };
    for k in [
        "package",
        "workspace",
        "dependencies",
        "dev-dependencies",
        "build-dependencies",
        "target",
    ] {
        check(k, m.get(k));
    }
    if let Some(pkg) = m.get("package").and_then(|p| p.as_table()) {
        if pkg.get("name").and_then(|n| n.as_str()).is_none() {
            ctx.mark_assessment_error("package.name is missing or not a string");
        }
    }
    check(
        "workspace.dependencies",
        m.get("workspace").and_then(|w| w.get("dependencies")),
    );
    if let Some(targets) = m.get("target").and_then(|t| t.as_table()) {
        for (cfg, v) in targets {
            check(&format!("target.{cfg}"), Some(v));
            for k in ["dependencies", "dev-dependencies", "build-dependencies"] {
                check(&format!("target.{cfg}.{k}"), v.get(k));
            }
        }
    }
    // Entries this scanner reads: a string or a table whose
    // `package`/`version`, when present, are strings.
    let mut sections: Vec<Option<&toml::Value>> =
        ["dependencies", "dev-dependencies", "build-dependencies"]
            .iter()
            .map(|k| m.get(*k))
            .collect();
    sections.push(m.get("workspace").and_then(|w| w.get("dependencies")));
    if let Some(targets) = m.get("target").and_then(|t| t.as_table()) {
        for v in targets.values() {
            sections.extend(
                ["dependencies", "dev-dependencies", "build-dependencies"]
                    .iter()
                    .map(|k| v.get(*k)),
            );
        }
    }
    for map in sections.into_iter().flatten().filter_map(|v| v.as_table()) {
        for (key, v) in map {
            let ok = v.as_str().is_some()
                || (v.as_table().is_some()
                    && v.get("package").is_none_or(|x| x.as_str().is_some())
                    && v.get("version").is_none_or(|x| x.as_str().is_some()));
            if !ok {
                ctx.mark_assessment_error(&format!("dependency {key} has an unsupported type"));
            }
        }
    }
}

/// A Cargo manifest shape: a `[package]` or `[workspace]` table. Valid
/// TOML without either (empty, `foo = 1`) was not understood as a manifest.
fn valid_cargo_manifest_shape(v: &toml::Value) -> bool {
    ["package", "workspace"]
        .iter()
        .any(|k| v.get(k).is_some_and(|t| t.as_table().is_some()))
}

/// A Cargo.lock shape, not merely valid TOML: known top-level keys only,
/// an integer `version` and/or `[[package]]`/`[root]`, and every package
/// entry a table with string `name` and `version`. Empty and wrong-shape
/// files are invalid; this is shape validation, not a full Cargo model.
fn valid_cargo_lock(text: &str) -> bool {
    let Ok(v) = toml::from_str::<toml::Value>(text) else {
        return false;
    };
    let Some(t) = v.as_table() else { return false };
    if t.is_empty()
        || !t.keys().all(|k| {
            matches!(
                k.as_str(),
                "version" | "package" | "root" | "metadata" | "patch"
            )
        })
        || v.get("version").is_some_and(|x| x.as_integer().is_none())
    {
        return false;
    }
    let packages_ok = match v.get("package") {
        None => true,
        Some(p) => p.as_array().is_some_and(|a| {
            a.iter().all(|e| {
                e.get("name").and_then(|x| x.as_str()).is_some()
                    && e.get("version").and_then(|x| x.as_str()).is_some()
                    && e.get("dependencies").is_none_or(|d| {
                        d.as_array()
                            .is_some_and(|a| a.iter().all(|x| x.as_str().is_some()))
                    })
            })
        }),
    };
    packages_ok
        && (v.get("version").is_some() || v.get("package").is_some() || v.get("root").is_some())
}

fn parse_lock_packages(content: &str) -> Vec<LockPkg> {
    let Ok(v) = toml::from_str::<toml::Value>(content) else {
        return Vec::new();
    };
    v.get("package")
        .and_then(|p| p.as_array())
        .map(|pkgs| {
            pkgs.iter()
                .filter_map(|p| {
                    Some(LockPkg {
                        name: p.get("name")?.as_str()?.to_string(),
                        version: p.get("version")?.as_str()?.to_string(),
                        deps: p
                            .get("dependencies")
                            .and_then(|d| d.as_array())
                            .map(|ds| {
                                ds.iter()
                                    .filter_map(|d| d.as_str())
                                    .map(|d| {
                                        let mut it = d.split_whitespace();
                                        (
                                            it.next().unwrap_or("").to_string(),
                                            it.next().map(|s| s.to_string()),
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Versions of `token` this package itself resolves, from its lockfile
/// dependency edges. When the package is not in the lockfile (workspace
/// root, stale lock), every locked copy is returned and the caller treats
/// a mixture as ambiguous rather than picking the first.
fn resolved_for(lock: &[LockPkg], package: Option<&str>, token: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let push = |v: String, out: &mut Vec<String>| {
        if !out.contains(&v) {
            out.push(v);
        }
    };
    if let Some(pkg) = package.and_then(|n| lock.iter().find(|p| p.name == n)) {
        for (name, ver) in &pkg.deps {
            if name == token {
                if let Some(v) = ver.clone().or_else(|| sole_version(lock, token)) {
                    push(v, &mut out);
                }
            }
        }
        return out;
    }
    for p in lock.iter().filter(|p| p.name == token) {
        push(p.version.clone(), &mut out);
    }
    out
}

fn sole_version(lock: &[LockPkg], token: &str) -> Option<String> {
    let mut it = lock.iter().filter(|p| p.name == token);
    let first = it.next()?;
    it.next().is_none().then(|| first.version.clone())
}

/// Versions of `token` reachable from `package` through lockfile edges.
fn reachable_versions(lock: &[LockPkg], package: &str, token: &str) -> Vec<String> {
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut stack: Vec<&LockPkg> = lock.iter().filter(|p| p.name == package).collect();
    let mut out: Vec<String> = Vec::new();
    while let Some(pkg) = stack.pop() {
        if seen.contains(&(pkg.name.clone(), pkg.version.clone())) {
            continue;
        }
        seen.push((pkg.name.clone(), pkg.version.clone()));
        for (name, ver) in &pkg.deps {
            for next in lock
                .iter()
                .filter(|p| &p.name == name && ver.as_ref().is_none_or(|v| v == &p.version))
            {
                if next.name == token && !out.contains(&next.version) {
                    out.push(next.version.clone());
                }
                stack.push(next);
            }
        }
    }
    out
}

fn manual_note(
    rule: &dyn Rule,
    token: &str,
    file: &str,
    line: usize,
    raw: &str,
    explanation: &str,
) -> Finding {
    let _ = token;
    Finding::new(
        rule.id(),
        rule.title(),
        Severity::Low,
        Confidence::Low,
        Kind::ManualReview,
        file,
    )
    .location(line, None, Some(raw))
    .explanation(explanation)
    .sources(&[
        "https://crates.io/crates/stellar-xdr/30.0.0",
        "https://github.com/stellar/stellar-protocol/blob/master/core/cap-0088.md",
    ])
    .recommendation(
        "Confirm the copy that decodes ledger data is Protocol 30 (stellar-xdr 30.0.0+).",
    )
    .limitations("Manual review: not a proven production decoding defect.")
}

// ---------------------------------------------------------------------------
// Manifest classification
// ---------------------------------------------------------------------------

fn classify_manifest(req: &str) -> ManifestReq {
    if req.starts_with('{') {
        // Inline table: a version field pins it; git/path/workspace does not.
        return match extract_version_field(req) {
            Some(v) => classify_pin(&v),
            None => ManifestReq::Unresolvable,
        };
    }
    let bare = req.trim().trim_matches('"');
    if is_range(bare) {
        return ManifestReq::Range;
    }
    match cargo_major_version(req) {
        Some(m) if m < MIN_PROTOCOL => ManifestReq::PinBelow(m),
        Some(_) => ManifestReq::PinAtOrAbove,
        None => ManifestReq::Unresolvable,
    }
}

fn classify_pin(v: &str) -> ManifestReq {
    match cargo_major_version(v) {
        Some(m) if m < MIN_PROTOCOL => ManifestReq::PinBelow(m),
        Some(_) => ManifestReq::PinAtOrAbove,
        None => ManifestReq::Unresolvable,
    }
}

/// A requirement is a *range* if it uses operators or an interval. Such
/// requirements cannot be resolved to a definite major from the manifest.
fn is_range(req: &str) -> bool {
    let r = req.trim().trim_matches('"');
    r.contains('>') || r.contains('<') || r.contains(',') || r.contains(' ')
}

// ---------------------------------------------------------------------------
// Lockfile resolution
// ---------------------------------------------------------------------------

/// Find the Cargo.lock for a manifest without leaving the scan root. A
/// workspace ancestor's lockfile wins over a stale nested one (Cargo
/// ignores member lockfiles); otherwise the nearest lockfile at or above
/// the manifest, up to and including the scan root.
fn nearest_lockfile(ctx: &FileCtx) -> Option<String> {
    // Fail closed without a canonical scan root: synthetic contexts never
    // consult the filesystem. Every candidate (workspace manifest and
    // lockfile) goes through `read_companion`, which rejects symlinks and
    // anything canonicalizing outside the root before reading it.
    let scan_root = ctx.scan_root.as_deref()?;
    let start = ctx.abs_path.as_deref()?.parent()?;
    let mut dirs: Vec<&Path> = Vec::new();
    let mut dir = Some(start);
    while let Some(d) = dir {
        if !d.starts_with(scan_root) {
            break;
        }
        dirs.push(d);
        if scan_root == d {
            break;
        }
        dir = d.parent();
    }
    // Consult every candidate before resolving: a refused or malformed
    // companion must be recorded for baseline protection even when an
    // earlier candidate resolves. Resolution priority is unchanged.
    let ancestors: Vec<Option<String>> = dirs
        .iter()
        .skip(1)
        .map(|d| ctx.read_companion(&d.join("Cargo.toml")))
        .collect();
    let locks: Vec<Option<String>> = dirs
        .iter()
        .map(|d| ctx.read_companion(&d.join("Cargo.lock")))
        .collect();
    // Every consulted candidate, not only the selected lock: malformed
    // or wrong-shape is a report error, never absence or resolution.
    if ancestors
        .iter()
        .flatten()
        .any(|t| toml::from_str::<toml::Value>(t).map_or(true, |v| !valid_cargo_manifest_shape(&v)))
    {
        ctx.mark_companion_error("consulted ancestor Cargo.toml is malformed or wrong-shape");
    }
    if locks.iter().flatten().any(|t| !valid_cargo_lock(t)) {
        ctx.mark_companion_error("consulted Cargo.lock is malformed or wrong-shape (subset shape check, not a full Cargo schema) and was not trusted as resolution");
    }
    if ctx.companion_failed() {
        return None;
    }
    for (i, ancestor) in ancestors.iter().enumerate() {
        let is_workspace = ancestor
            .as_deref()
            .and_then(|t| toml::from_str::<toml::Value>(t).ok())
            .is_some_and(|v| v.get("workspace").is_some());
        if is_workspace {
            if let Some(lock) = &locks[i + 1] {
                // Selected but untrusted: no resolution, no stale fallback.
                return valid_cargo_lock(lock).then(|| lock.clone());
            }
        }
    }
    locks
        .into_iter()
        .flatten()
        .next()
        .filter(|t| valid_cargo_lock(t))
}

// ---------------------------------------------------------------------------
// Emit helpers
// ---------------------------------------------------------------------------

fn pin_high(
    rule: &dyn Rule,
    token: &str,
    major: u32,
    file: &str,
    line: usize,
    raw: &str,
) -> Finding {
    Finding::new(
        rule.id(),
        rule.title(),
        Severity::High,
        Confidence::High,
        Kind::Static,
        file,
    )
    .location(line, None, Some(raw))
    .explanation(&format!(
        "{token} is pinned to major {major}, older than Protocol 30. It lacks the CAP-84 SC_ADDRESS_TYPE_MUXED_CONTRACT variant and the CAP-88 STELLAR_VALUE_*_MS arms, so ledger decoding fails on unknown union arms."
    ))
    .sources(&[
        "https://crates.io/crates/stellar-xdr/30.0.0",
        "https://github.com/stellar/stellar-protocol/blob/master/core/cap-0088.md",
    ])
    .recommendation("Upgrade to stellar-xdr 30.0.0+ before decoding Protocol 30 ledgers.")
    .limitations("Only applies if this crate decodes ledger data; confirm usage.")
}

fn pin_soroban_note(rule: &dyn Rule, token: &str, raw: &str, file: &str, line: usize) -> Finding {
    Finding::new(
        rule.id(),
        rule.title(),
        Severity::Low,
        Confidence::Low,
        Kind::ManualReview,
        file,
    )
    .location(line, None, Some(raw))
    .explanation(&format!(
        "{token} is pinned to a version predating the Protocol 30 SDK line. Existing Soroban contracts keep working unchanged after the upgrade; rebuild is required only to adopt CAP-87 (ML-DSA) host functions or to accept muxed contract addresses (CAP-84) as destinations."
    ))
    .sources(&[
        "https://stellar.org/blog/developers/bell-protocol-30-upgrade-guide",
        "https://github.com/stellar/stellar-protocol/blob/master/core/cap-0084.md",
    ])
    .recommendation("Rebuild against soroban-sdk 30.x if you need CAP-87 or muxed contract destinations; otherwise no action is required.")
    .limitations("Manual review: not a contract-compatibility break.")
}

fn lock_high(
    rule: &dyn Rule,
    token: &str,
    version: &str,
    file: &str,
    line: usize,
    raw: &str,
) -> Finding {
    Finding::new(
        rule.id(),
        rule.title(),
        Severity::High,
        Confidence::High,
        Kind::Static,
        file,
    )
    .location(line, None, Some(raw))
    .explanation(&format!(
        "Cargo.lock resolves {token} to {version}, older than Protocol 30. This is the version actually built and run, so ledger decoding uses the CAP-84/CAP-88-incomplete XDR regardless of the manifest requirement."
    ))
    .sources(&[
        "https://crates.io/crates/stellar-xdr/30.0.0",
        "https://github.com/stellar/stellar-protocol/blob/master/core/cap-0088.md",
    ])
    .recommendation("Run `cargo update stellar-xdr` so the lockfile resolves 30.0.0+, then rebuild.")
    .limitations("Based on the nearest Cargo.lock found for this manifest; a workspace may share one lockfile.")
}

fn lock_soroban_note(
    rule: &dyn Rule,
    token: &str,
    version: &str,
    file: &str,
    line: usize,
    raw: &str,
) -> Finding {
    Finding::new(
        rule.id(),
        rule.title(),
        Severity::Low,
        Confidence::Low,
        Kind::ManualReview,
        file,
    )
    .location(line, None, Some(raw))
    .explanation(&format!(
        "Cargo.lock resolves {token} to {version}, older than the Protocol 30 SDK line. Existing Soroban contracts keep working; rebuild is needed only for CAP-87 (ML-DSA) or to accept muxed contract addresses (CAP-84)."
    ))
    .sources(&[
        "https://stellar.org/blog/developers/bell-protocol-30-upgrade-guide",
        "https://github.com/stellar/stellar-protocol/blob/master/core/cap-0084.md",
    ])
    .recommendation("Rebuild against soroban-sdk 30.x if you need CAP-87 or muxed contract destinations.")
    .limitations("Manual review: not a contract-compatibility break.")
}

fn range_note(
    rule: &dyn Rule,
    token: &str,
    req: &str,
    file: &str,
    line: usize,
    raw: &str,
) -> Finding {
    Finding::new(
        rule.id(),
        rule.title(),
        Severity::Low,
        Confidence::Low,
        Kind::ManualReview,
        file,
    )
    .location(line, None, Some(raw))
    .explanation(&format!(
        "`{token} = {req}` is a version range or compound requirement and no Cargo.lock was found to resolve it. The resolved version may be Protocol 30-compatible or not; verify it before assuming incompatibility."
    ))
    .sources(&["https://stellar.org/blog/developers/bell-protocol-30-upgrade-guide"])
    .recommendation("Run `cargo generate-lockfile` (or update) and rerun this scan; the lockfile resolves the range.")
}

fn unresolvable_note(rule: &dyn Rule, token: &str, file: &str, line: usize, raw: &str) -> Finding {
    Finding::new(
        rule.id(),
        rule.title(),
        Severity::Low,
        Confidence::Low,
        Kind::ManualReview,
        file,
    )
    .location(line, None, Some(raw))
    .explanation(&format!(
        "{token} is referenced without a numeric version (git, path, or workspace dependency) and no Cargo.lock was found. The resolved version cannot be determined statically; verify it carries Protocol 30 (CAP-84/CAP-88) XDR."
    ))
    .sources(&[
        "https://crates.io/crates/stellar-xdr/30.0.0",
        "https://github.com/stellar/stellar-protocol/blob/master/core/cap-0084.md",
    ])
    .recommendation("Pin to the Protocol 30 release or confirm the resolved commit.")
}

fn extract_quoted(rhs: &str) -> String {
    let body = rhs.trim_start_matches('"');
    match body.find('"') {
        Some(end) => body[..end].to_string(),
        None => body.to_string(),
    }
}

fn extract_version_field(table: &str) -> Option<String> {
    let idx = table.find("version")?;
    let rest = table[idx + "version".len()..].trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    if rest.starts_with('"') {
        Some(extract_quoted(rest))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_quoted_reads_inner() {
        assert_eq!(extract_quoted("\"30.0.0\""), "30.0.0");
    }

    fn decls(src: &str) -> Vec<Decl> {
        let ctx = FileCtx::from_source("Cargo.toml", src);
        declarations(&ctx, &toml::from_str::<toml::Value>(src).unwrap())
    }

    #[test]
    fn declarations_bare_inline_renamed_and_prefix() {
        let d = decls("[dependencies]\nstellar-xdr = \"28.0.1\"\n");
        assert_eq!((d[0].line, d[0].req.as_str()), (2, "28.0.1"));
        let d = decls(
            "[dependencies]\nstellar-xdr = { version = \"30.0.0\", features = [\"parse\"] }\n",
        );
        assert_eq!(d[0].req, "30.0.0");
        let d = decls(
            "[dependencies]\nstellar_xdr = { package = \"stellar-xdr\", version = \"28.0.1\" }\n",
        );
        assert_eq!(
            (d[0].token.as_str(), d[0].req.as_str()),
            ("stellar-xdr", "28.0.1")
        );
        assert!(decls("[dependencies]\nstellar-xdr-extra = \"1.0\"\n").is_empty());
        let d = decls(
            "[dependencies]\nstellar-xdr = { git = \"https://github.com/stellar/stellar-xdr\" }\n",
        );
        assert!(matches!(
            classify_manifest(&d[0].req),
            ManifestReq::Unresolvable
        ));
        let d = decls("[dependencies]\nstellar-xdr.workspace = true\n");
        assert!(matches!(
            classify_manifest(&d[0].req),
            ManifestReq::Unresolvable
        ));
    }

    #[test]
    fn cargo_table_syntax_is_detected() {
        // Audit defect: `[dependencies.stellar-xdr]` was missed entirely.
        let ctx = FileCtx::from_source(
            "Cargo.toml",
            "[package]\nname = \"app\"\n\n[dependencies.stellar-xdr]\nversion = \"28.0.1\"\n",
        );
        let f = DependencyRule.scan(&ctx);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].line, Some(4));
    }

    #[test]
    fn multiple_declarations_normal_new_dev_old() {
        let ctx = FileCtx::from_source(
            "Cargo.toml",
            "[dependencies]\nstellar-xdr = \"30.0.0\"\n\n[dev-dependencies]\nstellar-xdr = \"28.0.1\"\n",
        );
        let f = DependencyRule.scan(&ctx);
        assert_eq!(f.len(), 1, "only the dev copy: {f:?}");
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].kind, Kind::ManualReview);
        assert_eq!(f[0].line, Some(5));
    }

    #[test]
    fn target_and_workspace_declarations_are_read() {
        let d = decls("[workspace.dependencies]\nsoroban-sdk = \"29.0.1\"\n\n[target.'cfg(unix)'.dependencies]\nstellar-xdr = \"28.0.1\"\n");
        assert_eq!(d.len(), 2);
    }

    #[test]
    fn lock_packages_keep_every_version_and_edges() {
        // Pre-audit: first locked version won, order-dependently.
        let lock = "version = 4\n\n[[package]]\nname = \"xdr2json\"\nversion = \"0.1.0\"\ndependencies = [\"stellar-xdr 30.0.0\"]\n\n[[package]]\nname = \"other\"\nversion = \"0.1.0\"\ndependencies = [\"stellar-xdr 28.0.0\"]\n\n[[package]]\nname = \"stellar-xdr\"\nversion = \"28.0.0\"\n\n[[package]]\nname = \"stellar-xdr\"\nversion = \"30.0.0\"\n";
        let pkgs = parse_lock_packages(lock);
        assert_eq!(
            resolved_for(&pkgs, Some("xdr2json"), "stellar-xdr"),
            vec!["30.0.0"]
        );
        assert_eq!(
            resolved_for(&pkgs, Some("other"), "stellar-xdr"),
            vec!["28.0.0"]
        );
        assert_eq!(resolved_for(&pkgs, None, "stellar-xdr").len(), 2);
    }

    #[test]
    fn flags_old_xdr_pin_as_high() {
        let ctx = FileCtx::from_source("Cargo.toml", "[dependencies]\nstellar-xdr = \"28.0.1\"\n");
        let f = DependencyRule.scan(&ctx);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SUR-1002");
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].kind, Kind::Static);
    }

    #[test]
    fn renamed_old_xdr_is_flagged() {
        let ctx = FileCtx::from_source(
            "Cargo.toml",
            "[dependencies]\nstellar_xdr = { package = \"stellar-xdr\", version = \"28.0.1\" }\n",
        );
        let f = DependencyRule.scan(&ctx);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn version_range_without_lockfile_is_manual_review_not_defect() {
        let ctx = FileCtx::from_source(
            "Cargo.toml",
            "[dependencies]\nstellar-xdr = \">=28, <31\"\n",
        );
        let f = DependencyRule.scan(&ctx);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, Kind::ManualReview);
        assert_eq!(f[0].severity, Severity::Low);
    }

    #[test]
    fn passes_current_xdr() {
        let ctx = FileCtx::from_source("Cargo.toml", "[dependencies]\nstellar-xdr = \"30.0.0\"\n");
        assert!(DependencyRule.scan(&ctx).is_empty());
    }

    #[test]
    fn passes_soroban_v30_rc() {
        let ctx = FileCtx::from_source(
            "Cargo.toml",
            "[dependencies]\nsoroban-sdk = \"30.0.0-rc.1\"\n",
        );
        assert!(DependencyRule.scan(&ctx).is_empty());
    }

    #[test]
    fn old_soroban_sdk_is_manual_review_not_defect() {
        let ctx = FileCtx::from_source("Cargo.toml", "[dependencies]\nsoroban-sdk = \"29.0.1\"\n");
        let f = DependencyRule.scan(&ctx);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, Kind::ManualReview);
        assert_eq!(f[0].severity, Severity::Low);
    }

    #[test]
    fn classify_manifest_distinguishes_pins_and_ranges() {
        assert!(matches!(
            classify_manifest("28.0.1"),
            ManifestReq::PinBelow(28)
        ));
        assert!(matches!(
            classify_manifest("30.0.0"),
            ManifestReq::PinAtOrAbove
        ));
        assert!(matches!(
            classify_manifest("^30"),
            ManifestReq::PinAtOrAbove
        ));
        assert!(matches!(classify_manifest(">=28, <31"), ManifestReq::Range));
        assert!(matches!(
            classify_manifest("{ git = \"https://x\" }"),
            ManifestReq::Unresolvable
        ));
        assert!(matches!(
            classify_manifest("{ package = \"stellar-xdr\", version = \"28.0.1\" }"),
            ManifestReq::PinBelow(28)
        ));
    }
}
