//! SUR-1003 — XDR / ledger-header decoding under CAP-88.
//!
//! CAP-88 adds `STELLAR_VALUE_SIGNED_MS` and `STELLAR_VALUE_EMPTY_TX_SET_MS`
//! arms to `StellarValue.ext`, plus a `closeTimeMs` (TimePointMs) field. XDR
//! decoding fails on unknown union arms, so any consumer that decodes
//! `StellarValue` / `LedgerHeader` / `LedgerCloseMeta` must handle the new arms.
//!
//! We scan **per match/switch block** (brace-depth tracked) rather than per file
//! or per line, so that:
//! - a block that already enumerates the `_MS` arms is treated as updated;
//! - a legacy block in the same file as an updated block is still flagged;
//! - a fully updated block (both pre-MS and `_MS` arms) is not flagged;
//! - a single arm line is reported once (mutually-exclusive branches).

use crate::report::{Confidence, Finding, Kind, Severity};
use crate::rules::Rule;
use crate::scan::FileCtx;

pub struct XdrHeaderRule;

impl Rule for XdrHeaderRule {
    fn id(&self) -> &'static str {
        "SUR-1003"
    }
    fn title(&self) -> &'static str {
        "StellarValue / ledger-header decoding omits CAP-88 millisecond arms"
    }
    fn description(&self) -> &'static str {
        "Flags match/switch blocks that enumerate StellarValueType arms without the new STELLAR_VALUE_*_MS arms added by CAP-88."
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
        "CAP-88"
    }
    fn limitations(&self) -> Option<&'static str> {
        Some("Source code only; comments are blanked and arm identity is read from the pattern. Per brace-delimited match/switch block: both CAP-88 arms are required, named or numeric (3/4, only when the header/signature identifies a StellarValue). A non-panicking wildcard/default or numeric-only evidence is Low/manual-review, never High. Multiline arms, Python match, macro-driven or opaque library decoders, and _MS handling in a called helper are out of scope.")
    }

    fn scan(&self, ctx: &FileCtx) -> Vec<Finding> {
        if !ctx.is_code() {
            return Vec::new();
        }
        let code = ctx.code_lines();
        let lower = code.join("\n").to_lowercase();
        if !references_ledger_value(&lower) {
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut depth: i32 = 0;
        let mut blocks: Vec<Block> = Vec::new();

        for (i, line) in code.iter().enumerate() {
            let ln = i + 1;
            let blanked = crate::scan::blank_strings(line, ctx.is_rust());
            let local = blanked.to_lowercase();
            let opens = blanked.matches('{').count() as i32;
            let closes = blanked.matches('}').count() as i32;

            if (local.contains("match ") || local.contains("switch")) && opens > 0 {
                // Subject context: header plus two preceding code lines (the
                // enclosing signature). Numeric arms are only read when this
                // identifies a StellarValue; a `LedgerHeader` mention
                // elsewhere in the file makes no switch a decoder.
                let mut subject = String::new();
                for l in code.iter().skip(i.saturating_sub(2)).take(3) {
                    subject.push_str(&crate::scan::blank_strings(l, ctx.is_rust()));
                    subject.push(' ');
                }
                blocks.push(Block {
                    start_depth: depth,
                    arms: Vec::new(),
                    subject: normalize(&subject),
                });
            }

            if let Some(block) = blocks.last_mut() {
                if is_arm_line(line) {
                    let pat = arm_pattern(line);
                    let norm = normalize(pat);
                    let signed_ms = norm.contains("stellarvaluesignedms");
                    let empty_ms = norm.contains("stellarvalueemptytxsetms");
                    let without_ms = norm
                        .replace("stellarvaluesignedms", "")
                        .replace("stellarvalueemptytxsetms", "");
                    let named_pre = without_ms.contains("stellarvaluesigned")
                        || without_ms.contains("stellarvalueemptytxset")
                        || without_ms.contains("stellarvaluebasic");
                    let t = pat.trim();
                    let wildcard = t == "_"
                        || t.starts_with("_ ")
                        || t.starts_with("_@")
                        || t == "default"
                        || t.starts_with("default:");
                    // A JS/Go `default:` body usually sits on the next lines.
                    // Comments are already blanked; blank string contents
                    // too, then require a real call/macro/keyword token.
                    let body: String = code
                        .iter()
                        .skip(i)
                        .take(3)
                        .map(|l| crate::scan::blank_strings(l, ctx.is_rust()))
                        .collect::<Vec<_>>()
                        .join(" ")
                        .to_lowercase();
                    let panic = is_panic_body(&body);
                    block.arms.push(Arm {
                        line_no: ln,
                        text: ctx.lines.get(i).cloned().unwrap_or_default(),
                        signed_ms,
                        empty_ms,
                        named_pre,
                        numerics: numeric_arms(pat),
                        wildcard,
                        panic_wildcard: wildcard && panic,
                    });
                }
            }

            depth += opens - closes;
            while blocks.last().is_some_and(|b| depth <= b.start_depth) {
                let block = blocks.pop().unwrap();
                out.extend(self.evaluate(ctx, &block));
            }
        }
        for block in &blocks {
            out.extend(self.evaluate(ctx, block));
        }
        out
    }
}

impl XdrHeaderRule {
    fn evaluate(&self, ctx: &FileCtx, block: &Block) -> Vec<Finding> {
        let numerics: std::collections::BTreeSet<u32> =
            block.arms.iter().flat_map(|a| a.numerics.clone()).collect();
        let named = block
            .arms
            .iter()
            .any(|a| a.named_pre || a.signed_ms || a.empty_ms);
        let subject_known = block.subject.contains("stellarvalue");
        if !named && !(subject_known && !numerics.is_empty()) {
            return Vec::new();
        }
        let signed_ms = block.arms.iter().any(|a| a.signed_ms) || numerics.contains(&3);
        let empty_ms = block.arms.iter().any(|a| a.empty_ms) || numerics.contains(&4);
        if signed_ms && empty_ms {
            return Vec::new();
        }
        let pre: Vec<&Arm> = block.arms.iter().filter(|a| a.named_pre).collect();
        let wildcard = block.arms.iter().find(|a| a.wildcard);
        let panic_wildcard = block.arms.iter().any(|a| a.panic_wildcard);
        // A lone _MS arm with no pre-MS arm and no wildcard is a filter, not
        // evidence of an enumerating decoder.
        let is_decoder = !pre.is_empty() || numerics.iter().any(|n| *n <= 2) || wildcard.is_some();
        if !is_decoder {
            return Vec::new();
        }
        let missing = match (signed_ms, empty_ms) {
            (false, false) => "STELLAR_VALUE_SIGNED_MS (3) and STELLAR_VALUE_EMPTY_TX_SET_MS (4)",
            (false, true) => "STELLAR_VALUE_SIGNED_MS (3)",
            _ => "STELLAR_VALUE_EMPTY_TX_SET_MS (4)",
        };
        let manual = |arm: &Arm, why: &str| {
            Finding::new(
                self.id(),
                self.title(),
                Severity::Low,
                Confidence::Low,
                Kind::ManualReview,
                &ctx.rel_path,
            )
            .location(arm.line_no, None, Some(&arm.text))
            .explanation(&format!(
                "{why} Confirm {missing} is handled; XDR decoding fails on unknown union arms."
            ))
            .sources(&["https://github.com/stellar/stellar-protocol/blob/master/core/cap-0088.md"])
            .recommendation(
                "Handle both CAP-88 millisecond arms explicitly, or switch to named arms.",
            )
            .limitations("Manual review: arm handling is not statically resolvable here.")
        };
        if let Some(w) = wildcard.filter(|_| !panic_wildcard) {
            // A non-panicking wildcard/default may already absorb the new
            // arms; that is uncertain, never a High defect claim.
            return vec![manual(
                w,
                "This StellarValue block relies on a wildcard/default arm for at least one CAP-88 millisecond variant.",
            )];
        }
        if !named {
            let arm = block.arms.iter().find(|a| !a.numerics.is_empty()).unwrap();
            return vec![manual(
                arm,
                "Numeric discriminant match over a StellarValue does not enumerate both CAP-88 arms.",
            )];
        }
        let anchors: Vec<&Arm> = if pre.is_empty() {
            // One _MS arm plus a panicking wildcard: the other _MS arm
            // demonstrably reaches the panic.
            block.arms.iter().filter(|a| a.panic_wildcard).collect()
        } else {
            pre
        };
        anchors
            .into_iter()
            .map(|arm| {
                Finding::new(self.id(), self.title(), self.severity(), Confidence::Medium, Kind::Static, &ctx.rel_path)
                    .location(arm.line_no, None, Some(&arm.text))
                    .explanation(&format!("This match block enumerates StellarValue type arms without {missing}. XDR decoding fails on unknown union arms, so Protocol 30 ledgers may fail to decode here."))
                    .sources(&["https://github.com/stellar/stellar-protocol/blob/master/core/cap-0088.md", "https://stellar.org/blog/developers/bell-protocol-30-upgrade-guide"])
                    .recommendation("Update to the Protocol 30 XDR and handle both _MS arms as equivalents of the whole-second arms.")
                    .limitations("Detects named-arm enumeration within a brace-delimited block; see rule limitations.")
            })
            .collect()
    }
}

struct Block {
    start_depth: i32,
    arms: Vec<Arm>,
    subject: String,
}

struct Arm {
    line_no: usize,
    text: String,
    signed_ms: bool,
    empty_ms: bool,
    named_pre: bool,
    numerics: Vec<u32>,
    wildcard: bool,
    panic_wildcard: bool,
}

/// A panicking body: `throw`/`raise` as a standalone keyword, or
/// panic/abort/fatal/todo/unimplemented/unreachable as a macro or call.
/// Substrings of other identifiers (`panic_count`) never count; callers
/// blank strings and comments first.
fn is_panic_body(body: &str) -> bool {
    let b = body.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let word = &body[start..i];
            if matches!(word, "throw" | "raise") {
                return true;
            }
            if matches!(
                word,
                "panic" | "abort" | "fatal" | "todo" | "unimplemented" | "unreachable"
            ) {
                let rest = body[i..].trim_start();
                if rest.starts_with('!') || rest.starts_with('(') {
                    return true;
                }
            }
        } else {
            i += 1;
        }
    }
    false
}

fn is_arm_line(line: &str) -> bool {
    let t = line.trim_start();
    line.contains("=>") || t.starts_with("case ") || t.starts_with("default:")
}

/// The arm pattern: the text before `=>` (Rust) or before `:` for a `case`
/// label. Arm identity is read from the pattern, never from string literals
/// or trailing comments elsewhere on the line (comments are already blanked).
fn arm_pattern(line: &str) -> &str {
    let t = line.trim();
    if let Some(pos) = t.find("=>") {
        // A single-line `match v { Arm => .. }` keeps the header before `{`.
        let pat = &t[..pos];
        return pat.rsplit('{').next().unwrap_or(pat).trim();
    }
    if t.starts_with("default:") {
        return "default";
    }
    if let Some(rest) = t.strip_prefix("case ") {
        if let Some(c) = rest.find(':') {
            return &t[..5 + c];
        }
    }
    t
}

/// Lowercase with `_` removed, so `STELLAR_VALUE_SIGNED_MS`,
/// `StellarValueSignedMs` and Go's `StellarValueTypeStellarValueSignedMs`
/// all compare equal.
fn normalize(s: &str) -> String {
    s.to_lowercase().replace('_', "")
}

/// Numeric discriminants of a `case 3:` / `case 1, 2:` / `3 =>` / `0 | 1 =>`
/// pattern. A pattern containing an identifier is not numeric.
fn numeric_arms(pat: &str) -> Vec<u32> {
    let t = pat.trim().strip_prefix("case ").unwrap_or(pat.trim());
    if t.is_empty()
        || !t
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '|' | ',' | ' ' | '\t'))
    {
        return Vec::new();
    }
    t.split(|c: char| !c.is_ascii_digit())
        .filter(|x| !x.is_empty())
        .filter_map(|x| x.parse().ok())
        .collect()
}

fn references_ledger_value(lower: &str) -> bool {
    let n = normalize(lower);
    n.contains("stellarvalue") || n.contains("ledgerheader") || n.contains("ledgerclosemeta")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::FileCtx;

    fn ctx(file: &str, src: &str) -> FileCtx {
        FileCtx::from_source(file, src)
    }

    #[test]
    fn flags_named_arms_without_ms() {
        let src = "fn f(t: StellarValueType) {\n    match t {\n        StellarValueType::StellarValueSigned => a(),\n        StellarValueType::StellarValueEmptyTxSet => b(),\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        // One finding per arm line, and only one kind each: no double report.
        assert_eq!(f.len(), 2, "expected one finding per arm line, got {f:?}");
        assert!(f.iter().all(|x| x.kind == Kind::Static));
        assert_eq!(f.iter().filter(|x| x.line == Some(3)).count(), 1);
        assert_eq!(f.iter().filter(|x| x.line == Some(4)).count(), 1);
    }

    #[test]
    fn passes_when_ms_arms_present() {
        // Both _MS arms are required (the pre-audit test had only SIGNED_MS
        // and encoded the one-arm-suppresses-the-other defect).
        let src = "fn f(t: StellarValueType) {\n    match t {\n        STELLAR_VALUE_SIGNED => a(),\n        STELLAR_VALUE_SIGNED_MS => a(),\n        STELLAR_VALUE_EMPTY_TX_SET_MS => a(),\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert!(
            f.is_empty(),
            "fully updated block must not be flagged: {f:?}"
        );
    }

    #[test]
    fn flags_only_the_legacy_block_in_a_mixed_file() {
        // One block handles the _MS arm; a second block does not. Only the
        // legacy block's pre-MS arm must be flagged.
        let src = "fn modern(v: &StellarValueType) {\n    match v {\n        StellarValueType::StellarValueSignedMs => a(),\n    }\n}\n\nfn legacy(v: &StellarValueType) {\n    match v {\n        StellarValueType::StellarValueSigned => b(),\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert_eq!(f.len(), 1, "only the legacy arm should be flagged: {f:?}");
        assert_eq!(f[0].line, Some(9));
        assert_eq!(f[0].kind, Kind::Static);
    }

    #[test]
    fn ignores_unrelated_files() {
        let src = "fn add(a: i32, b: i32) -> i32 { a + b }";
        let ctx = ctx("x.rs", src);
        assert!(XdrHeaderRule.scan(&ctx).is_empty());
    }

    #[test]
    fn numeric_discriminant_is_manual_review() {
        let src = "fn f(v: StellarValue) {\n    match v.ext {\n        case 1: signed(),\n        case 2: empty(),\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert!(f.iter().any(|x| x.kind == Kind::ManualReview));
        assert!(!f.iter().any(|x| x.kind == Kind::Static));
    }

    #[test]
    fn multiline_arm_is_not_flagged_documented_limitation() {
        // Documented gap: the arm name and `=>` must be on the same line.
        let src = "fn f(v: &StellarValueType) {\n    match v {\n        StellarValueType::StellarValueSigned\n            => emit(),\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert!(
            f.is_empty(),
            "multiline arms are a documented false negative: {f:?}"
        );
    }

    #[test]
    fn named_arm_on_a_single_line_match_is_flagged() {
        // A single-line match whose named arm sits on the keyword line is
        // detected (the arm carries `=>`).
        let src = "fn f(v: &StellarValueType) {\n    match v { StellarValueType::StellarValueSigned => a(), }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert_eq!(f.len(), 1, "named single-line arm must be flagged: {f:?}");
        assert_eq!(f[0].kind, Kind::Static);
    }

    #[test]
    fn numeric_single_line_match_is_not_flagged_documented_limitation() {
        // Documented gap: a numeric `case` arm sharing the `switch`/`match`
        // keyword line is not detected.
        let src = "fn f(x: i32) {\n    switch (x) { case 1: a(), }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert!(
            f.is_empty(),
            "numeric single-line case arms are a documented false negative: {f:?}"
        );
    }

    #[test]
    fn brace_in_string_literal_does_not_false_positive_on_updated_block() {
        // Documented gap: brace counting does not ignore braces inside string
        // literals. This pins that such a block is still treated as updated
        // (no misleading finding) when it contains the _MS arm.
        let src = concat!(
            "fn f(v: &StellarValueType) {\n",
            "    match v {\n",
            "        StellarValueType::StellarValueSignedMs => { let s = \"}\"; a() },\n",
            "    }\n",
            "}\n"
        );
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert!(
            f.is_empty(),
            "updated block with a string-literal brace must not be flagged: {f:?}"
        );
    }

    // ---- adversarial-audit regressions ----

    #[test]
    fn arm_name_inside_a_string_literal_is_not_an_arm() {
        // A match over an unrelated enum whose arm string mentions a
        // stellar-value name must not be flagged.
        let src = "fn kind(v: &StellarValue) -> &str {\n    match v.level {\n        Level::A => \"stellar_value_signed\",\n        Level::B => \"other\",\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert!(
            f.is_empty(),
            "a string literal arm value must not be flagged: {f:?}"
        );
    }

    #[test]
    fn trailing_comment_does_not_mark_block_updated() {
        // A `// TODO: StellarValueSignedMs` comment must not suppress the finding.
        let src = "fn f(v: &StellarValueType) {\n    match v {\n        StellarValueType::StellarValueSigned => a(), // TODO: StellarValueSignedMs\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert_eq!(f.len(), 1, "legacy arm must still be flagged: {f:?}");
        assert_eq!(f[0].kind, Kind::Static);
        assert_eq!(f[0].line, Some(3));
    }

    #[test]
    fn helper_named_closetime_ms_does_not_mark_block_updated() {
        // A helper call named `closetime_ms` on the arm must not suppress the
        // finding; the `_MS` signal must come from the arm pattern.
        let src = "fn f(v: &StellarValueType) {\n    match v {\n        StellarValueType::StellarValueSigned => closetime_ms(v),\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert_eq!(f.len(), 1, "legacy arm must still be flagged: {f:?}");
        assert_eq!(f[0].kind, Kind::Static);
    }

    #[test]
    fn pattern_only_arm_classification_ignores_string_values() {
        // A named pre-MS arm with a string value that happens to contain the
        // word "signed" is still classified by its pattern.
        let src = "fn f(v: &StellarValueType) {\n    match v {\n        StellarValueType::StellarValueSigned => \"signed_value\".into(),\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert_eq!(f.len(), 1, "the arm pattern is the pre-MS variant: {f:?}");
        assert_eq!(f[0].kind, Kind::Static);
    }

    // ---- Regression tests ----

    #[test]
    fn numeric_3_and_4_are_recognized_as_updated() {
        let src = "function f(v: StellarValue) {\n  switch (v.type) {\n    case 1: return a();\n    case 2: return b();\n    case 3: return a();\n    case 4: return b();\n  }\n}\n";
        assert!(XdrHeaderRule.scan(&ctx("x.ts", src)).is_empty());
    }

    #[test]
    fn numeric_missing_arms_are_low_manual_review() {
        let src = "function f(v: StellarValue) {\n  switch (v.type) {\n    case 1: return a();\n    case 3: return a();\n  }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.ts", src));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].kind, Kind::ManualReview);
        assert!(f[0].explanation.contains("EMPTY_TX_SET_MS"));
    }

    #[test]
    fn unrelated_case_in_ledger_header_file_does_not_fire() {
        let src = "type LedgerHeader struct{}\n\nfunc level(n int) int {\n  switch n {\n    case 1: return 1\n    case 2: return 2\n  }\n}\n";
        assert!(XdrHeaderRule.scan(&ctx("x.go", src)).is_empty());
    }

    #[test]
    fn one_ms_arm_plus_panic_wildcard_is_flagged() {
        let src = "fn f(v: &StellarValueType) {\n    match v {\n        StellarValueType::StellarValueSignedMs => a(),\n        _ => panic!(\"unknown\"),\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, Kind::Static);
    }

    #[test]
    fn one_ms_arm_with_pre_arm_still_flags_missing_second() {
        let src = "fn f(v: &StellarValueType) {\n    match v {\n        StellarValueType::StellarValueSigned => a(),\n        StellarValueType::StellarValueSignedMs => a(),\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].explanation.contains("EMPTY_TX_SET_MS"));
    }

    #[test]
    fn non_panicking_wildcard_is_low_manual_review() {
        let src = "fn f(v: &StellarValueType) {\n    match v {\n        StellarValueType::StellarValueSigned => a(),\n        _ => handle_other(v),\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].kind, Kind::ManualReview);
    }

    #[test]
    fn markdown_decoder_never_fires() {
        let src = "match v { StellarValueType::StellarValueSigned => a(), }\n";
        assert!(XdrHeaderRule.scan(&ctx("x.md", src)).is_empty());
    }

    #[test]
    fn panic_in_string_comment_or_identifier_is_not_a_panic_arm() {
        for body in [
            "log(\"panic\")",
            "handle_other(v) // panic",
            "panic_count(v)",
        ] {
            let src = format!("fn f(v: &StellarValueType) {{\n    match v {{\n        StellarValueType::StellarValueSigned => a(),\n        _ => {body},\n    }}\n}}\n");
            let f = XdrHeaderRule.scan(&ctx("x.rs", &src));
            assert_eq!(f.len(), 1, "{body}: {f:?}");
            assert_eq!(f[0].severity, Severity::Low, "{body}");
            assert_eq!(f[0].kind, Kind::ManualReview, "{body}");
        }
    }

    #[test]
    fn real_panic_wildcard_stays_high() {
        let src = "fn f(v: &StellarValueType) {\n    match v {\n        StellarValueType::StellarValueSigned => a(),\n        _ => panic!(\"unknown\"),\n    }\n}\n";
        let f = XdrHeaderRule.scan(&ctx("x.rs", src));
        assert!(
            f.iter()
                .any(|x| x.severity == Severity::High && x.kind == Kind::Static),
            "{f:?}"
        );
    }
}
