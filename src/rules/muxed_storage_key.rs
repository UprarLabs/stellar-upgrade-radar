//! SUR-1006 — muxed contract (W) addresses used as Soroban storage keys.
//!
//! CAP-84 § *`SC_ADDRESS_TYPE_MUXED_CONTRACT` is prohibited in storage keys*:
//!
//! > a muxed contract address is meant to support off-chain multiplexing and
//! > would by definition be a mistake to use in a contract data storage key.
//! > **The Soroban host will produce an error** if
//! > `SC_ADDRESS_TYPE_MUXED_CONTRACT` is present in a contract data key `SCVal`
//! > (either directly, or anywhere in the nested containers). This restriction
//! > is applied to all kinds of contract data storage, including instance
//! > storage.
//!
//! The host therefore errors at runtime, so storing through a `MuxedAddress`
//! key is a defect, not a preference.
//!
//! Detection is deliberately local: only a storage call on the same line whose
//! key argument is a parameter explicitly typed `MuxedAddress` is reported as
//! `static`. A parameter typed plain `Address` is never reported: under
//! CAP-84 a muxed contract address is rejected before it can become a plain
//! `Address` (see SUR-1005), so claiming one might reach a storage key would
//! contradict the protocol model.
//!
//! Out of scope: data-flow across functions or files, nested tuples,
//! `Vec<MuxedAddress>` keys, and dynamically chosen storage types.

use crate::report::{Confidence, Finding, Kind, Severity};
use crate::rules::Rule;
use crate::scan::FileCtx;

pub struct MuxedStorageKeyRule;

impl Rule for MuxedStorageKeyRule {
    fn id(&self) -> &'static str {
        "SUR-1006"
    }
    fn title(&self) -> &'static str {
        "Muxed contract (W) address used as a Soroban storage key"
    }
    fn description(&self) -> &'static str {
        "Flags a Soroban storage call whose key is a `MuxedAddress` parameter. CAP-84 makes the host error when SC_ADDRESS_TYPE_MUXED_CONTRACT appears in a contract data key."
    }
    fn severity(&self) -> Severity {
        Severity::Medium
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
        Some("Rust, same-line, bare-identifier keys only, scoped to the declaring function; comments blanked. A plain Address key is never flagged (CAP-84 rejects muxed contract addresses before they can become a plain Address). Multiline chains, DataKey::Balance(who), tuples/vectors, helpers, extend_ttl and cross-function flow are not detected.")
    }

    fn scan(&self, ctx: &FileCtx) -> Vec<Finding> {
        if !ctx.is_rust() {
            return Vec::new();
        }
        let code = ctx.code_lines();
        if !code.iter().any(|l| l.contains(".storage()")) {
            return Vec::new();
        }
        // A plain `Address` can never carry a muxed contract address:
        // CAP-84 / SUR-1005's model is that it is rejected on the way in.
        // Only an explicitly `MuxedAddress`-typed key is evidence, and only
        // within the function that declares it (a same-named plain
        // parameter in another function is not the same value).
        let mut out = Vec::new();
        let mut muxed: Vec<String> = Vec::new();
        let mut in_signature = false;
        for (i, line) in code.iter().enumerate() {
            let t = line.trim_start();
            if t.starts_with("fn ") || t.contains(" fn ") || t.starts_with("pub fn ") {
                muxed.clear();
                in_signature = true;
            }
            if in_signature {
                muxed.extend(typed_params(line, "MuxedAddress"));
                if line.contains('{') || line.trim_end().ends_with(';') {
                    in_signature = false;
                }
            }
            let Some(call) = storage_call(line) else {
                continue;
            };
            let Some(key) = call.key else { continue };
            if muxed.contains(&key) {
                out.push(
                    Finding::new(self.id(), self.title(), Severity::Medium, Confidence::High, Kind::Static, &ctx.rel_path)
                        .location(i + 1, None, ctx.lines.get(i).map(|s| s.as_str()))
                        .explanation(&format!(
                            "`{key}` is a `MuxedAddress` used as the key of `{}`. CAP-84 prohibits a muxed contract address in a contract data key: the Soroban host produces an error if SC_ADDRESS_TYPE_MUXED_CONTRACT appears in a key SCVal, including nested containers and instance storage.",
                            call.op
                        ))
                        .sources(&["https://github.com/stellar/stellar-protocol/blob/master/core/cap-0084.md"])
                        .recommendation("Store the underlying non-muxed contract address instead (decompose the muxed address into its base address and id, and use the base address as the key).")
                        .limitations("Static evidence: the parameter type is explicitly `MuxedAddress` in this function."),
                );
            }
        }
        out
    }
}

/// A recognised storage call on one line.
struct StorageCall {
    op: String,
    key: Option<String>,
}

/// Matches `env.storage().persistent().set(&key, &v)` and the `temporary` /
/// `instance` variants, plus `has`/`remove`/`get`, returning the operation label
/// and the first argument (the key) when it is a plain identifier reference.
fn storage_call(line: &str) -> Option<StorageCall> {
    let s = line.replace(' ', "");
    let storage = "storage()";
    let si = s.find(storage)?;
    let rest = &s[si..];

    let storage_type = if rest.contains(".persistent()") {
        "persistent"
    } else if rest.contains(".temporary()") {
        "temporary"
    } else if rest.contains(".instance()") {
        "instance"
    } else {
        return None;
    };

    let op = ["set", "has", "remove", "get"]
        .iter()
        .find(|o| rest.contains(&format!(".{o}(")))?;

    // The key is the first argument of the operation, referenced as `&name`
    // (or `name`), and must be a bare identifier so we do not guess about
    // expressions, tuples, or vectors.
    let after = &rest[rest.find(&format!(".{op}("))? + op.len() + 2..];
    // Arguments up to this call's closing paren, so a single-argument
    // `get(&who)` is not read as `&who);`. First top-level comma ends key.
    let mut depth = 1i32;
    let mut end = after.len();
    let mut comma = None;
    for (i, c) in after.char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => {
                depth -= 1;
                if depth == 0 {
                    end = i;
                    break;
                }
            }
            ',' if depth == 1 && comma.is_none() => comma = Some(i),
            _ => {}
        }
    }
    let first = after[..comma.unwrap_or(end).min(end)]
        .trim_start_matches('&')
        .trim();
    let key: String = first
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if key.is_empty() || key.len() != first.len() {
        // Expression / literal / tuple / vector: out of scope.
        return Some(StorageCall {
            op: format!("{storage_type}().{op}"),
            key: None,
        });
    }
    Some(StorageCall {
        op: format!("{storage_type}().{op}"),
        key: Some(key),
    })
}

/// Parameter names declared with the given type, e.g. `who: MuxedAddress`.
fn typed_params(content: &str, ty: &str) -> Vec<String> {
    let mut all = typed_params_needle(content, &format!(": {ty}"));
    all.extend(typed_params_needle(content, &format!(":{ty}")));
    all
}

fn typed_params_needle(content: &str, needle: &str) -> Vec<String> {
    let needle = needle.to_string();
    let mut out = Vec::new();
    for line in content.lines() {
        let mut rest = line;
        while let Some(pos) = rest.find(&needle) {
            let name: String = rest[..pos]
                .chars()
                .rev()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if !name.is_empty() {
                out.push(name);
            }
            rest = &rest[pos + needle.len()..];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(file: &str, src: &str) -> FileCtx {
        FileCtx::from_source(file, src)
    }

    #[test]
    fn flags_muxed_address_as_persistent_key() {
        let src = "pub fn set(env: Env, who: MuxedAddress) {\n    env.storage().persistent().set(&who, &1u32);\n}\n";
        let f = MuxedStorageKeyRule.scan(&ctx("lib.rs", src));
        assert_eq!(f.len(), 1, "expected one finding, got {f:?}");
        assert_eq!(f[0].rule_id, "SUR-1006");
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].kind, Kind::Static);
        assert_eq!(f[0].line, Some(2));
        assert!(f[0].explanation.contains("MuxedAddress"));
    }

    #[test]
    fn flags_temporary_and_instance_storage() {
        for ty in ["temporary", "instance"] {
            let src = format!(
                "pub fn set(env: Env, who: MuxedAddress) {{\n    env.storage().{ty}().set(&who, &1u32);\n}}\n"
            );
            let f = MuxedStorageKeyRule.scan(&ctx("lib.rs", &src));
            assert_eq!(f.len(), 1, "{ty} storage must be detected: {f:?}");
        }
    }

    #[test]
    fn plain_address_key_is_never_flagged() {
        // Pre-audit this emitted Low/manual-review on the theory a W address
        // might reach the key; CAP-84 says a plain Address rejects it first.
        let src = "pub fn set(env: Env, who: Address) {\n    env.storage().persistent().set(&who, &1u32);\n}\n";
        assert!(MuxedStorageKeyRule.scan(&ctx("lib.rs", src)).is_empty());
    }

    #[test]
    fn same_named_plain_param_in_another_fn_does_not_fire() {
        let src = concat!(
            "pub fn a(env: Env, who: MuxedAddress) { let _ = who; }\n",
            "pub fn b(env: Env, who: Address) {\n",
            "    env.storage().persistent().set(&who, &1u32);\n}\n"
        );
        assert!(MuxedStorageKeyRule.scan(&ctx("lib.rs", src)).is_empty());
    }

    #[test]
    fn commented_storage_call_does_not_fire() {
        let src = "pub fn set(env: Env, who: MuxedAddress) {\n    // env.storage().persistent().set(&who, &1u32);\n}\n";
        assert!(MuxedStorageKeyRule.scan(&ctx("lib.rs", src)).is_empty());
    }

    #[test]
    fn converted_muxed_address_is_not_flagged() {
        let src = "pub fn set(env: Env, who: MuxedAddress) {\n    let base = who.to_address();\n    env.storage().persistent().set(&base, &1u32);\n}\n";
        let f = MuxedStorageKeyRule.scan(&ctx("lib.rs", src));
        assert!(
            f.iter().all(|x| x.kind != Kind::Static),
            "a converted address must not be a static defect: {f:?}"
        );
    }

    #[test]
    fn non_address_keys_are_ignored() {
        for src in [
            "pub fn set(env: Env, id: u32, sym: Symbol) {\n    env.storage().persistent().set(&id, &1u32);\n}\n",
            "pub fn set(env: Env, sym: Symbol) {\n    env.storage().instance().set(&sym, &1u32);\n}\n",
        ] {
            assert!(
                MuxedStorageKeyRule.scan(&ctx("lib.rs", src)).is_empty(),
                "non-address key must not be flagged: {src}"
            );
        }
    }

    #[test]
    fn no_storage_usage_is_ignored() {
        let src = "pub fn f(who: MuxedAddress) {}\n";
        assert!(MuxedStorageKeyRule.scan(&ctx("lib.rs", src)).is_empty());
    }

    #[test]
    fn no_duplicate_finding_for_one_key() {
        let src = "pub fn set(env: Env, who: MuxedAddress) {\n    env.storage().persistent().set(&who, &1u32);\n    env.storage().persistent().extend_ttl(&who, 1, 2);\n}\n";
        let f = MuxedStorageKeyRule.scan(&ctx("lib.rs", src));
        assert_eq!(
            f.len(),
            1,
            "one storage usage must yield one finding: {f:?}"
        );
    }

    #[test]
    fn single_argument_get_has_remove_are_detected() {
        for op in ["get", "has", "remove"] {
            let src = format!("pub fn f(env: Env, who: MuxedAddress) {{\n    env.storage().persistent().{op}(&who);\n}}\n");
            assert_eq!(
                MuxedStorageKeyRule.scan(&ctx("lib.rs", &src)).len(),
                1,
                "{op}"
            );
        }
    }

    #[test]
    fn irrelevant_get_is_not_a_finding() {
        for src in [
            "pub fn f(env: Env, who: Address) {\n    env.storage().persistent().get(&who);\n}\n",
            "pub fn f(env: Env, who: MuxedAddress) {\n    let _ = env.storage(); map.get(&who);\n}\n",
            "pub fn f(env: Env, who: MuxedAddress) {\n    env.storage().persistent().get(&DataKey::Balance(who));\n}\n",
        ] {
            assert!(MuxedStorageKeyRule.scan(&ctx("lib.rs", src)).is_empty(), "{src}");
        }
    }
}
