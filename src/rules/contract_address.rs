//! SUR-1005 — Soroban contract parameters that reject muxed contract (W) addresses.
//!
//! CAP-84 makes a muxed contract address a valid destination for a Stellar Asset
//! Contract `transfer`/`mint`. The Bell upgrade guide states the contract-side
//! consequence explicitly:
//!
//! > If your contract accepts addresses from users ... decide whether it should
//! > accept the muxed variant: a function declared with a plain `Address` rejects
//! > a W address, and one declared with `MuxedAddress` accepts both.
//!
//! So a `#[contractimpl]` function that takes an `Address` parameter can never
//! receive a W address. Whether that is a defect depends on the contract's
//! intent, which static analysis cannot know — this rule therefore emits a
//! `ManualReview` candidate, not a breakage claim.
//!
//! Deliberately narrow: only public contract entry points (inside a
//! `#[contractimpl]` block) with a parameter typed `Address` are reported.
//! Internal helper functions, `MuxedAddress` parameters, and non-contract code
//! are out of scope.

use crate::report::{Confidence, Finding, Kind, Severity};
use crate::rules::Rule;
use crate::scan::FileCtx;

pub struct ContractAddressRule;

impl Rule for ContractAddressRule {
    fn id(&self) -> &'static str {
        "SUR-1005"
    }
    fn title(&self) -> &'static str {
        "Contract entry point takes a plain Address and rejects muxed contract (W) addresses"
    }
    fn description(&self) -> &'static str {
        "Flags public functions inside a #[contractimpl] block whose parameter is typed `Address`. Per CAP-84, a plain `Address` parameter rejects a muxed contract (W) address; `MuxedAddress` accepts both."
    }
    fn severity(&self) -> Severity {
        Severity::Low
    }
    fn kind(&self) -> Kind {
        Kind::ManualReview
    }
    fn protocol(&self) -> &'static str {
        "30"
    }
    fn cap(&self) -> &'static str {
        "CAP-84"
    }
    fn limitations(&self) -> Option<&'static str> {
        Some("Manual review only: whether a contract *should* accept a muxed contract address is a design decision this rule cannot make. Rust only; comments/strings blanked. Only entry-point signatures directly inside a #[contractimpl] block (pub fn, or fn in a trait impl) are read, and only their parameter list: private functions, locals and return types never fire. Macro-expanded signatures, type aliases, qualified paths and generic wrappers are out of scope.")
    }

    fn scan(&self, ctx: &FileCtx) -> Vec<Finding> {
        if !ctx.is_rust() {
            return Vec::new();
        }
        // Comments blanked, string contents blanked: neither can create a
        // contractimpl block, a signature, or brace nesting.
        let code: Vec<String> = ctx
            .code_lines()
            .iter()
            .map(|l| crate::scan::blank_strings(l, true))
            .collect();
        if !code.iter().any(|l| l.contains("contractimpl")) {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut in_impl = false;
        let mut impl_is_trait = false;
        let mut depth: i32 = 0;
        // Signature being collected: (line number, text) from the `fn` line
        // until its parameter list closes.
        let mut signature: Option<Vec<(usize, String)>> = None;

        for (i, line) in code.iter().enumerate() {
            if !in_impl {
                if line.contains("#[contractimpl]") || line.contains("#[contractimpl(") {
                    in_impl = true;
                    impl_is_trait = false;
                    depth = 0;
                }
                continue;
            }
            let depth_before = depth;
            depth += line.matches('{').count() as i32;
            depth -= line.matches('}').count() as i32;
            if depth_before == 0 && line.trim_start().starts_with("impl") {
                // `impl Trait for Contract`: trait methods carry no `pub`.
                impl_is_trait = line.contains(" for ");
            }

            if signature.is_none() && depth_before == 1 {
                // Only items directly in the impl block: locals and nested
                // items sit deeper. Entry points are `pub fn` in an inherent
                // impl, or a plain `fn` in a trait impl.
                let t = line.trim_start();
                let is_entry = t.starts_with("pub fn ")
                    || t.starts_with("pub unsafe fn ")
                    || (impl_is_trait && (t.starts_with("fn ") || t.starts_with("unsafe fn ")));
                if is_entry {
                    signature = Some(Vec::new());
                }
            }
            if let Some(sig) = &mut signature {
                sig.push((i + 1, line.clone()));
                let joined: String = sig.iter().map(|(_, l)| l.as_str()).collect();
                if let Some((params_at, params)) = parameter_list(&joined) {
                    let sig = signature.take().unwrap();
                    for (offset, param) in address_params(params) {
                        let ln = line_at_offset(&sig, params_at + offset);
                        out.push(
                            Finding::new(self.id(), self.title(), self.severity(), Confidence::Low, Kind::ManualReview, &ctx.rel_path)
                                .location(ln, None, ctx.lines.get(ln - 1).map(|s| s.as_str()))
                                .explanation(&format!(
                                    "`{param}` is typed `Address`. Per CAP-84 a plain `Address` parameter rejects a muxed contract (W) address, while `MuxedAddress` accepts both muxed and non-muxed. Confirm whether this entry point should accept W addresses."
                                ))
                                .sources(&[
                                    "https://github.com/stellar/stellar-protocol/blob/master/core/cap-0084.md",
                                    "https://stellar.org/blog/developers/bell-protocol-30-upgrade-guide",
                                ])
                                .recommendation("If the entry point should accept muxed contract addresses, change the parameter type to `MuxedAddress`; otherwise document the restriction.")
                                .limitations("Manual review: accepting a muxed contract address is a design decision, not a defect."),
                        );
                    }
                } else if line.contains(';') || sig.len() > 20 {
                    signature = None;
                }
            }

            if depth <= 0 && line.contains('}') {
                in_impl = false;
                signature = None;
            }
        }
        out
    }
}

/// Text inside the first balanced `(...)` of a signature, once it closes.
fn parameter_list(sig: &str) -> Option<(usize, &str)> {
    let start = sig.find('(')?;
    let mut depth = 0i32;
    for (i, c) in sig[start..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((start + 1, &sig[start + 1..start + i]));
                }
            }
            _ => {}
        }
    }
    None
}

fn line_at_offset(sig: &[(usize, String)], mut offset: usize) -> usize {
    for (ln, text) in sig {
        if offset < text.len() {
            return *ln;
        }
        offset -= text.len();
    }
    sig.last().map(|(ln, _)| *ln).unwrap_or(1)
}

/// Every plain-`Address` parameter in a parameter list: `(offset, name)`.
/// Accepts `to: Address`, `to:Address` and `to: &Address`; rejects
/// `MuxedAddress`, `Vec<Address>`, `Option<Address>` and qualified paths
/// whose last segment is not bare `Address` typed directly after the colon.
fn address_params(params: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let b = params.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b':' || b.get(i + 1) == Some(&b':') || (i > 0 && b[i - 1] == b':') {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
            j += 1;
        }
        if b.get(j) == Some(&b'&') {
            j += 1;
            while j < b.len() && b[j] == b' ' {
                j += 1;
            }
        }
        if params[j..].starts_with("Address") {
            let after = params[j + "Address".len()..].chars().next();
            if !after.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                let name: String = params[..i]
                    .chars()
                    .rev()
                    .skip_while(|c| *c == ' ')
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                if !name.is_empty() && name != "self" {
                    out.push((i, name));
                }
            }
        }
        i += 1;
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
    fn flags_address_param_in_contractimpl() {
        let src = "#[contractimpl]\nimpl Token {\n    pub fn transfer(env: Env, to: Address, amount: i128) {}\n}\n";
        let f = ContractAddressRule.scan(&ctx("lib.rs", src));
        assert_eq!(f.len(), 1, "expected one finding, got {f:?}");
        assert_eq!(f[0].rule_id, "SUR-1005");
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].kind, Kind::ManualReview);
        assert_eq!(f[0].line, Some(3));
        assert!(f[0].explanation.contains("`to`"));
    }

    #[test]
    fn does_not_flag_muxed_address() {
        let src = "#[contractimpl]\nimpl Token {\n    pub fn transfer(env: Env, to: MuxedAddress, amount: i128) {}\n}\n";
        assert!(
            ContractAddressRule.scan(&ctx("lib.rs", src)).is_empty(),
            "MuxedAddress accepts both forms and must not be flagged"
        );
    }

    #[test]
    fn does_not_flag_code_outside_contractimpl() {
        let src = "fn helper(to: Address) {}\n";
        assert!(
            ContractAddressRule.scan(&ctx("lib.rs", src)).is_empty(),
            "a non-entry-point helper is out of scope"
        );
    }

    #[test]
    fn does_not_flag_wrapped_address_types() {
        let src =
            "#[contractimpl]\nimpl Token {\n    pub fn batch(env: Env, tos: Vec<Address>) {}\n}\n";
        assert!(
            ContractAddressRule.scan(&ctx("lib.rs", src)).is_empty(),
            "Vec<Address> is not a plain Address parameter"
        );
    }

    #[test]
    fn ignores_files_without_contractimpl() {
        let src = "fn f(to: Address) {}";
        assert!(ContractAddressRule.scan(&ctx("lib.rs", src)).is_empty());
    }

    // ---- Regression tests ----

    #[test]
    fn locals_comments_and_private_fns_do_not_fire() {
        let src = concat!(
            "#[contractimpl]\nimpl Token {\n",
            "    pub fn run(env: Env) {\n",
            "        let who: Address = env.current_contract_address();\n",
            "        // to: Address in a comment\n",
            "    }\n",
            "    fn helper(to: Address) {}\n",
            "    pub(crate) fn internal(to: Address) {}\n",
            "}\n"
        );
        assert!(ContractAddressRule.scan(&ctx("lib.rs", src)).is_empty());
    }

    #[test]
    fn tight_spacing_and_later_params_fire() {
        let src = "#[contractimpl]\nimpl Token {\n    pub fn transfer(env: Env, from: Address, to:Address, amount: i128) {}\n}\n";
        let f = ContractAddressRule.scan(&ctx("lib.rs", src));
        assert_eq!(f.len(), 2, "{f:?}");
    }

    #[test]
    fn multiline_signature_and_trait_impl_fire() {
        let src = concat!(
            "#[contractimpl]\nimpl TokenInterface for Token {\n",
            "    fn transfer(\n        env: Env,\n        to: Address,\n    ) {}\n",
            "}\n"
        );
        let f = ContractAddressRule.scan(&ctx("lib.rs", src));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].line, Some(5));
    }

    #[test]
    fn return_type_and_same_line_local_do_not_fire() {
        let src = "#[contractimpl]\nimpl Token {\n    pub fn who(env: Env) -> Address { let x: Address = y(); x }\n}\n";
        assert!(ContractAddressRule.scan(&ctx("lib.rs", src)).is_empty());
    }
}
