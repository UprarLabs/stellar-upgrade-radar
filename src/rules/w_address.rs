//! SUR-1001 — muxed contract address (W-address) handling under CAP-84/SEP-23.
//!
//! A W address uses `STRKEY_MUXED_CONTRACT` (version byte `0xb0`, first char `W`).
//! An application that validates addresses by enumerating only the pre-CAP-84
//! strkey prefixes will reject W addresses. We flag **literal prefix/version-byte
//! allowlists** that omit the W variant.
//!
//! Precision rules (from adversarial audit):
//! - Context is computed from **code only**: string-literal contents and comments
//!   are ignored, so a doc string like `"the address format"` or a comment does
//!   not create address context. Context requires a strkey/muxed/Soroban-address
//!   type term, or an allowlist-named declaration — a bare `address`/`prefix`
//!   substring in an unrelated identifier is not enough.
//! - A char/string allowlist must be a real enumeration (an array literal, or a
//!   `const`/`static`/`let` binding whose name is allowlist-ish). An arbitrary
//!   short string such as `"GMC"` is not treated as an allowlist.
//! - Version-byte arrays additionally require a strkey/muxed term in the same
//!   declaration, so unrelated byte arrays are not flagged.
//! - Allowlist arrays may span multiple lines.

use crate::report::{Confidence, Finding, Kind, Severity};
use crate::rules::Rule;
use crate::rules::{STRKEY_NON_W_BYTES, STRKEY_NON_W_CHARS, W_STRKEY_CHAR, W_VERSION_BYTE};
use crate::scan::FileCtx;

pub struct WAddressRule;

impl Rule for WAddressRule {
    fn id(&self) -> &'static str {
        "SUR-1001"
    }
    fn title(&self) -> &'static str {
        "Strkey allowlist omits W-address (CAP-84/SEP-23) variant"
    }
    fn description(&self) -> &'static str {
        "Flags literal strkey prefix/version-byte allowlists (in strkey/address code) that enumerate known non-W variants but exclude the W (muxed contract) variant."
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
        "CAP-84"
    }
    fn limitations(&self) -> Option<&'static str> {
        Some("Source code only (prose/Markdown/JSON/text and generated reports are never scanned); comments are blanked first. Context is per array unit plus the two preceding code lines, not file-global: a provable strkey/muxed/SCAddress term in code is required, with >=3 unique non-W prefixes; matching characters, a predicate, or a generic allowlist name alone is ambiguous and not flagged (absence of a finding there is not proof the input is clean). Multi-character tokens (asset codes such as XLM) and duplicate characters do not count; account/signer-named validation is excluded because W is never an account or signer. Regex, startsWith, length, database and routing validation, dynamically built allowlists, and library-delegated validation are out of scope.")
    }

    fn scan(&self, ctx: &FileCtx) -> Vec<Finding> {
        // Code only: prose, Markdown, JSON/text data and generated reports
        // quoting an allowlist are not address validation.
        if !ctx.is_code() {
            return Vec::new();
        }
        // Comments are blanked before anything is scanned, so a commented-out
        // allowlist can neither fire nor create context.
        let code = ctx.code_lines();
        let mut findings = Vec::new();
        for (ln, unit) in array_units(&code) {
            let first = ctx
                .lines
                .get(ln - 1)
                .map(|s| s.trim())
                .unwrap_or("")
                .to_string();
            // Per-unit context: the unit plus the two preceding code lines
            // (a signature/declaration header), with string contents blanked.
            // A strkey term elsewhere in the file does not make an unrelated
            // array an allowlist.
            let mut context = String::new();
            for l in code.iter().skip(ln.saturating_sub(3)).take(2.min(ln - 1)) {
                context.push_str(l);
                context.push(' ');
            }
            context.push_str(&unit);
            let context = crate::scan::blank_strings(&context, ctx.is_rust()).to_lowercase();
            // Account/signer-only validation legitimately excludes W (a
            // muxed *contract* address is never an account or signer).
            if context.contains("signer") || context.contains("account") {
                continue;
            }
            // High requires provable Stellar context in code. Matching
            // characters, a validation predicate, or a generic name such
            // as PREFIXES/VALID_GRADES is ambiguous and never enough.
            let strong = has_strong_context(&context);

            // Strategy 1: char/string allowlist enumeration. Unique
            // characters only: `['G','G','G']` is not an enumeration, and
            // multi-character tokens (asset codes such as "XLM") are not
            // prefix characters.
            if let Some(found) = char_allowlist_chars(&unit) {
                let unique: std::collections::BTreeSet<char> = found.into_iter().collect();
                let non_w = unique
                    .iter()
                    .filter(|c| STRKEY_NON_W_CHARS.contains(c))
                    .count();
                if strong && non_w >= 3 && !unique.contains(&W_STRKEY_CHAR) {
                    findings.push(emit(
                        self,
                        &ctx.rel_path,
                        ln,
                        char_allowlist_column(&first),
                        &first,
                        "This allowlist enumerates known strkey prefixes but omits the W (muxed contract address) variant. After Protocol 30, addresses beginning with W are valid destinations for Stellar Asset Contract transfers and will be rejected here.",
                        "Add the W variant to the allowlist, or replace hand-rolled validation with a maintained strkey library that understands CAP-84.",
                    ));
                }
            }

            // Strategy 2: version-byte allowlist (requires a strkey/muxed
            // term in the unit context; unique bytes only).
            if (context.contains("strkey") || context.contains("muxed"))
                && (unit.contains("0x") || unit.contains("0X"))
            {
                let bytes: std::collections::BTreeSet<u32> = hex_bytes(&unit).into_iter().collect();
                let non_w_b = bytes
                    .iter()
                    .filter(|b| STRKEY_NON_W_BYTES.contains(b))
                    .count();
                if non_w_b >= 2 && !bytes.contains(&W_VERSION_BYTE) {
                    let col = first.find("0x").or_else(|| first.find("0X")).map(|p| p + 1);
                    findings.push(emit(
                        self,
                        &ctx.rel_path,
                        ln,
                        col,
                        &first,
                        "This version-byte allowlist enumerates known non-W strkey version bytes but omits 0xb0 (STRKEY_MUXED_CONTRACT), so W addresses are rejected.",
                        "Add version byte 0xb0 to the supported set.",
                    ));
                }
            }
        }
        findings
    }
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

/// Strong address/strkey evidence in code (string/comment contents removed).
fn has_strong_context(code: &str) -> bool {
    [
        "strkey",
        "muxed",
        "scaddress",
        "muxedcontract",
        "muxedaddress",
    ]
    .iter()
    .any(|k| code.contains(k))
}

fn is_allowlist_name(name: &str) -> bool {
    let n = name.to_lowercase();
    ["strkey", "prefix", "allow", "muxed", "valid"]
        .iter()
        .any(|k| n.contains(k))
}

/// The binding name of a `const`/`static`/`let` declaration, if the unit is one.
fn declaration_name(unit: &str) -> Option<String> {
    let t = unit.trim_start();
    let t = t.strip_prefix("pub ").unwrap_or(t);
    let t = t.strip_prefix("export ").unwrap_or(t);
    let t = t.strip_prefix("pub ").unwrap_or(t);
    for kw in ["const ", "static ", "let ", "var ", "val ", "final "] {
        if let Some(rest) = t.strip_prefix(kw) {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    // Bare assignment (`STRKEY_PREFIXES = [...]`, `prefixes := [...]`).
    let name: String = t
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    let rest = t[name.len()..].trim_start();
    if !name.is_empty()
        && (rest.starts_with('=') || rest.starts_with(":=") || rest.starts_with(':'))
        && !rest.starts_with("==")
    {
        return Some(name);
    }
    None
}

// ---------------------------------------------------------------------------
// Array units (multi-line aware)
// ---------------------------------------------------------------------------

/// Split the file into units, joining array literals that span multiple lines so
/// an allowlist written one character per line is analysed as one unit.
fn array_units(lines: &[String]) -> Vec<(usize, String)> {
    let mut units = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = &lines[i];
        let opens = line.matches('[').count();
        let closes = line.matches(']').count();
        if opens > closes {
            let start = i;
            let mut acc = line.clone();
            let mut depth = opens as i32 - closes as i32;
            let mut j = i;
            while depth > 0 && j + 1 < lines.len() {
                j += 1;
                acc.push(' ');
                acc.push_str(&lines[j]);
                depth +=
                    lines[j].matches('[').count() as i32 - lines[j].matches(']').count() as i32;
            }
            units.push((start + 1, acc));
            i = j + 1;
            continue;
        }
        units.push((i + 1, line.clone()));
        i += 1;
    }
    units
}

/// Characters of a strkey prefix/string allowlist, or `None` when the unit is not
/// an allowlist enumeration.
fn char_allowlist_chars(unit: &str) -> Option<Vec<char>> {
    if unit.contains('[') && unit.contains(']') {
        // Single-character tokens only: "XLM" is an asset code, not three
        // strkey prefixes.
        let chars: Vec<char> = quoted_bodies(unit)
            .iter()
            .filter(|b| b.chars().count() == 1)
            .flat_map(|b| b.chars())
            .filter(|c| STRKEY_NON_W_CHARS.contains(c) || *c == W_STRKEY_CHAR)
            .collect();
        return if chars.is_empty() { None } else { Some(chars) };
    }
    // Packed string form (`const STRKEY_PREFIXES: &str = "GMCBXT"`).
    let name = declaration_name(unit)?;
    if !is_allowlist_name(&name) {
        return None;
    }
    let chars = quoted_prefix_chars(unit);
    if chars.is_empty() {
        None
    } else {
        Some(chars)
    }
}

/// Bodies of quoted literals on a unit, in order (each literal once).
fn quoted_bodies(line: &str) -> Vec<String> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\'' || b[i] == b'"' {
            let quote = b[i];
            let mut j = i + 1;
            while j < b.len() && b[j] != quote {
                if b[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            if j < b.len() {
                out.push(line[i + 1..j].to_string());
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Characters appearing as quoted prefix tokens: single-char tokens (`'G'`) and
/// packed string tokens whose contents are entirely strkey-alphabet characters
/// (`"GMCBXT"`). A token mixing in other characters is ignored.
fn quoted_prefix_chars(line: &str) -> Vec<char> {
    let mut out = Vec::new();
    for body in quoted_bodies(line) {
        if body.is_empty() || body.len() > 16 {
            continue;
        }
        if body
            .chars()
            .all(|c| STRKEY_NON_W_CHARS.contains(&c) || c == W_STRKEY_CHAR)
        {
            out.extend(body.chars());
        }
    }
    out
}

/// 1-based column of the opening quote of the first quoted prefix token.
fn char_allowlist_column(line: &str) -> Option<usize> {
    for (i, quote) in line.char_indices().filter(|(_, c)| *c == '\'' || *c == '"') {
        let Some(end) = line[i + 1..].find(quote) else {
            continue;
        };
        let body = &line[i + 1..i + 1 + end];
        if body
            .chars()
            .any(|c| STRKEY_NON_W_CHARS.contains(&c) || c == W_STRKEY_CHAR)
        {
            return Some(i + 1);
        }
    }
    None
}

fn hex_bytes(line: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for tok in line.split(|c: char| !(c.is_ascii_hexdigit() || c == 'x' || c == 'X')) {
        let stripped = tok.trim_start_matches("0x").trim_start_matches("0X");
        if stripped.len() == 2 {
            if let Ok(v) = u32::from_str_radix(stripped, 16) {
                out.push(v);
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn emit(
    rule: &dyn Rule,
    file: &str,
    line: usize,
    column: Option<usize>,
    raw: &str,
    expl: &str,
    rec: &str,
) -> Finding {
    Finding::new(
        rule.id(),
        rule.title(),
        rule.severity(),
        Confidence::High,
        rule.kind(),
        file,
    )
    .location(line, column, Some(raw))
    .explanation(expl)
    .recommendation(rec)
    .sources(&[
        "https://github.com/stellar/stellar-protocol/blob/master/core/cap-0084.md",
        "https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0023.md",
    ])
    .limitations(
        "Only literal allowlists with per-unit provable Stellar context in source code; confirm custom decoders and other validation shapes manually.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Confidence, Kind, Severity};
    use crate::scan::FileCtx;

    fn ctx(file: &str, src: &str) -> FileCtx {
        FileCtx::from_source(file, src)
    }

    #[test]
    fn flags_char_allowlist_missing_w() {
        let src =
            "fn valid_strkey_prefix(c: char) -> bool { ['G','M','C','B','X','T'].contains(&c) }";
        let f = WAddressRule.scan(&ctx("x.rs", src));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SUR-1001");
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].confidence, Confidence::High);
        assert_eq!(f[0].kind, Kind::Static);
        assert_eq!(f[0].line, Some(1));
        assert_eq!(f[0].column, Some(src.find('\'').unwrap() + 1));
    }

    #[test]
    fn flags_packed_string_allowlist_missing_w() {
        let src = "const STRKEY_PREFIXES: &str = \"GMCBXT\";";
        let f = WAddressRule.scan(&ctx("x.rs", src));
        assert_eq!(f.len(), 1, "packed string form must be detected");
    }

    #[test]
    fn does_not_flag_allowlist_with_w() {
        let src = "fn valid_strkey_prefix(c: char) -> bool { ['G','M','W','C'].contains(&c) }";
        assert!(WAddressRule.scan(&ctx("x.rs", src)).is_empty());
    }

    #[test]
    fn does_not_flag_unrelated_char_set_without_address_context() {
        let src = "fn palette() -> [char; 3] { ['G','M','C'] }";
        assert!(WAddressRule.scan(&ctx("x.rs", src)).is_empty());
    }

    #[test]
    fn comment_mentioning_address_does_not_create_context() {
        let src = "// no address context here\nfn palette() -> [char; 3] { ['G','M','C'] }";
        assert!(WAddressRule.scan(&ctx("x.rs", src)).is_empty());
    }

    #[test]
    fn strip_comments_preserves_url_inside_string() {
        let src = r#"let u = "https://example.org"; // address-context"#;
        let stripped = crate::scan::strip_comments(src, false, true);
        assert!(stripped.contains("https://example.org"));
        assert!(!stripped.contains("address-context"));
    }

    #[test]
    fn strip_comments_handles_escaped_quote() {
        let src = r#"let s = "a\"b//c"; // trailing"#;
        let stripped = crate::scan::strip_comments(src, false, true);
        assert!(stripped.contains(r#""a\"b//c""#));
        assert!(!stripped.contains("trailing"));
    }

    #[test]
    fn url_string_does_not_truncate_a_genuine_allowlist() {
        let src = concat!(
            "fn valid_strkey_prefix(c: char) -> bool { ",
            "let _ = \"https://x.org\"; ",
            "['G','M','C','B','X','T'].contains(&c) }"
        );
        let f = WAddressRule.scan(&ctx("x.rs", src));
        assert_eq!(
            f.len(),
            1,
            "allowlist on a URL-string line must be flagged: {f:?}"
        );
    }

    #[test]
    fn does_not_flag_library_based_validation() {
        let src =
            "fn valid_address(s: &str) -> bool { stellar_strkey::Strkey::from_string(s).is_ok() }";
        assert!(WAddressRule.scan(&ctx("x.rs", src)).is_empty());
    }

    #[test]
    fn flags_byte_array_missing_w() {
        let src = "const STRKEY_ALLOWED: [u8; 3] = [0x30, 0x60, 0x90];";
        let f = WAddressRule.scan(&ctx("x.rs", src));
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn does_not_flag_byte_array_with_w() {
        let src = "const STRKEY_ALLOWED: [u8; 4] = [0x30, 0x60, 0x90, 0xb0];";
        assert!(WAddressRule.scan(&ctx("x.rs", src)).is_empty());
    }

    #[test]
    fn ignores_lines_with_few_chars() {
        assert!(WAddressRule.scan(&ctx("x.rs", "let x = 'X';")).is_empty());
    }

    // ---- adversarial-audit regressions ----

    #[test]
    fn does_not_flag_address_word_inside_a_string() {
        let src =
            "let doc = \"this describes the address format\";\nfn palette() -> [char; 3] { ['G', 'M', 'C'] }\n";
        assert!(
            WAddressRule.scan(&ctx("x.rs", src)).is_empty(),
            "a string must not create address context"
        );
    }

    #[test]
    fn does_not_flag_unrelated_prefix_identifier() {
        let src = "fn set_prefix_label() { let colors = ['G', 'M', 'C']; }\n";
        assert!(
            WAddressRule.scan(&ctx("x.rs", src)).is_empty(),
            "an unrelated identifier must not create context"
        );
    }

    #[test]
    fn does_not_flag_unrelated_hex_bytes() {
        let src = "fn address_palette() -> [u8; 3] { [0x90, 0xb8, 0x78] }\n";
        assert!(
            WAddressRule.scan(&ctx("x.rs", src)).is_empty(),
            "unrelated byte arrays must not be flagged"
        );
    }

    #[test]
    fn does_not_flag_short_strkey_string() {
        let src = "fn valid_strkey_prefix() { let s = \"GMC\"; }\n";
        assert!(
            WAddressRule.scan(&ctx("x.rs", src)).is_empty(),
            "an arbitrary short string is not an allowlist"
        );
    }

    #[test]
    fn flags_multiline_char_allowlist() {
        let src = "fn valid_strkey_prefix(c: char) -> bool {\n    ['G',\n     'M',\n     'C',\n     'B',\n     'X',\n     'T'].contains(&c)\n}\n";
        let f = WAddressRule.scan(&ctx("x.rs", src));
        assert_eq!(f.len(), 1, "multi-line allowlist must be detected: {f:?}");
        assert_eq!(f[0].line, Some(2));
    }

    #[test]
    fn flags_allowlist_named_prefixes_without_strkey() {
        // Formerly asserted this fired; a generic name is not Stellar
        // evidence, so that expectation encoded the false positive.
        let src = "const PREFIXES: &[char] = &['G', 'M', 'C', 'B'];\n";
        assert!(WAddressRule.scan(&ctx("x.rs", src)).is_empty());
    }

    // ---- Regression tests (2026-12-11 audit) ----

    #[test]
    fn audit_comment_and_duplicate_chars_do_not_fire() {
        let src = "fn strkey(){}\n// old: ['G','M','C']\nlet grades=['G','G','G'];\n";
        assert!(WAddressRule.scan(&ctx("x.rs", src)).is_empty());
    }

    #[test]
    fn prose_markdown_and_generated_reports_never_fire() {
        let src = "strkey allowlist ['G','M','C','B','X','T'].contains(&c)\n";
        for f in ["README.md", "report.json", "report.txt", "notes.txt"] {
            assert!(WAddressRule.scan(&ctx(f, src)).is_empty(), "{f}");
        }
    }

    #[test]
    fn asset_codes_are_not_prefixes() {
        let src = "const strkeyAssets = [\"XLM\", \"USDC\", \"BTC\"];\nfn f(c) { return [\"XLM\",\"GMC\"].includes(c); }\n";
        assert!(WAddressRule.scan(&ctx("x.ts", src)).is_empty());
    }

    #[test]
    fn unrelated_array_in_strkey_file_does_not_fire() {
        let src = "fn decode_strkey() {}\n\n\nfn palette() -> [char; 3] { ['G', 'M', 'C'] }\n";
        assert!(WAddressRule.scan(&ctx("x.rs", src)).is_empty());
    }

    #[test]
    fn signer_and_account_only_allowlists_do_not_fire() {
        for src in [
            "const SIGNER_STRKEY_PREFIXES: &[char] = &['G', 'M', 'C'];\n",
            "fn valid_account_strkey(c: char) -> bool {\n    ['G', 'M', 'C', 'B'].contains(&c)\n}\n",
        ] {
            assert!(WAddressRule.scan(&ctx("x.rs", src)).is_empty(), "{src}");
        }
    }

    #[test]
    fn genuine_js_strkey_allowlist_fires() {
        let src = "export const STRKEY_PREFIXES = ['G', 'M', 'C', 'B'];\n";
        assert_eq!(WAddressRule.scan(&ctx("x.ts", src)).len(), 1);
    }

    #[test]
    fn gmct_predicate_without_stellar_context_is_not_high() {
        for src in [
            "fn f(c: char) -> bool { ['G','M','C','T'].contains(&c) }\n",
            "const VALID_GRADES: &[char] = &['G', 'M', 'C', 'T'];\n",
            "const PREFIXES: &[char] = &['G', 'M', 'C', 'B'];\n",
        ] {
            assert!(WAddressRule.scan(&ctx("x.rs", src)).is_empty(), "{src}");
        }
    }

    #[test]
    fn multiline_array_opening_without_quote_with_strkey_context_fires() {
        let src = "const STRKEY_PREFIXES: &[char] = &[\n    'G',\n    'M',\n    'C',\n];\n";
        assert_eq!(WAddressRule.scan(&ctx("x.rs", src)).len(), 1);
    }
}
