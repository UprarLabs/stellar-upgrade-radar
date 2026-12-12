# Protocol source registry

This is the registry of claims the rules rely on, mirrored by hand in
`src/sources.rs` (not generated from this file — the two can drift, and
findings carry URLs, not these claim sentences). SDK entries were recorded
in **2026-10** and, except where a later correction is noted, have **not**
been re-verified since; treat "latest"/"none released" below as dated
observations, not current status. Coverage note: listing a CAP here does not
mean a rule covers it — CAP-87 is essentially not covered, and events/
indexers and infrastructure versions are absent (see `docs/RULES.md`).

## Protocol 30 — Bell

| Source | URL | Key claims used by the tool |
|--------|-----|------------------------------|
| Bell Protocol 30 Upgrade Guide | https://stellar.org/blog/developers/bell-protocol-30-upgrade-guide | Testnet vote 2026-11-03, mainnet vote 2026-11-23. SDK upgrade required for CAP-84 and CAP-88 consumers. CAP-88 adds new `StellarValue` arms; decoders of that data must update or fail on unknown arms. CAP-84 adds the W strkey (muxed contract address); surfaces meant to receive one must accept it, while account/signer and plain-`Address` surfaces legitimately reject it. |
| Introducing Bell, Protocol 30 | https://stellar.org/blog/developers/introducing-bell-protocol-30-on-stellar | CAP-84 = muxed contract addresses (W prefix). CAP-88 = millisecond ledger close times. CAP-87 = ML-DSA host functions (Ed25519 unchanged at transaction level). |
| Protocol upgrades overview | https://stellar.org/protocol-upgrades | Protocol upgrade history and mechanism. |

## Core CAPs

| CAP | URL | Status | Key claims |
|-----|-----|--------|------------|
| CAP-84 Muxed Contract Addresses | https://github.com/stellar/stellar-protocol/blob/master/core/cap-0084.md | Implemented | Adds `SC_ADDRESS_TYPE_MUXED_CONTRACT` (contract id + u64). New strkey prefix W (version byte 0xb0 per SEP-23). SAC `transfer` accepts a muxed contract address as `to`; events carry `to_muxed_id`. Prohibited in contract storage keys; a plain `Address` argument rejects a W address. Additive; no backward incompatibility. |
| CAP-87 ML-DSA host functions | https://github.com/stellar/stellar-protocol/blob/master/core/cap-0087.md | Implemented | Adds `verify_sig_ml_dsa_44/65/87` host functions. No backward incompatibilities. Network-level signatures remain Ed25519. |
| CAP-88 Millisecond close times | https://github.com/stellar/stellar-protocol/blob/master/core/cap-0088.md | Implemented | Adds `STELLAR_VALUE_SIGNED_MS` and `STELLAR_VALUE_EMPTY_TX_SET_MS` arms + `closeTimeMs` (TimePointMs). Old whole-second arms no longer produced. `closeTime == closeTimeMs / 1000`. Time bounds, `minSeqAge`, predicates, Soroban `ledger_timestamp` keep whole-second semantics. Consecutive ledgers may close in the same whole second. |
| CAP-67 Muxed accounts (predecessor) | https://github.com/stellar/stellar-protocol/blob/master/core/cap-0067.md | Active | Origin of `to_muxed_id` event convention and storage-key prohibition reused by CAP-84. |

## SEPs

| SEP | URL | Key claims |
|-----|-----|------------|
| SEP-23 Strkeys | https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0023.md | `STRKEY_MUXED_CONTRACT = 22 << 3`, version byte `0xb0`, first char `W`. Updated 2026-09-18. |

## SDK / XDR releases (verified against official registries/release notes, 2026-10)

| Ecosystem | Package / module | Protocol 30 line | Evidence |
|-----------|------------------|------------------|----------|
| Rust | `stellar-xdr` (crates.io) | 30.0.0 | crates.io; carries CAP-84 + CAP-88 XDR |
| Rust | `soroban-sdk` (crates.io) | major 30 (30.0.0-rc.1 as recorded 2026-10; current stable not re-verified) | crates.io |
| JS/TS | `@stellar/stellar-sdk` (npm) | **17.3+ within major 17 only** | v17.3.0 notes titled "Protocol 30"; v17.0.0 is "Protocol 28". **v16.4.0 is not treated as ready**: although titled "Protocol 30", its own notes say `Address`, `scValToNative`, and helpers throw on muxed contract addresses, so SUR-1002 reports it Predates/Medium. 16.4.1+/16.5+ and other majors were not verified and are Low/manual-review, never auto-Ready |
| Go | `github.com/stellar/go-stellar-sdk` | **0.8+ within 0.x** (other majors manual-review) | v0.8.0 release notes "Adds Support for Protocol 30 (CAP-0084/87/88)" |
| Python | `stellar-sdk` (PyPI, StellarCN/py-stellar-base) | none verified as of 2026-10 | CAP-84 support was under CHANGELOG "Pending" (latest tag then 16.1.1); not re-verified since |
| Elixir | `stellar_sdk` (hex, kommitters) | none verified as of 2026-10 | latest then, v0.23.0 (2026-06-03), had no Protocol 30 note; not re-verified since |

Sources consulted for SDK readiness:
- https://github.com/stellar/rs-soroban-sdk/releases
- https://github.com/stellar/js-stellar-sdk/releases (verified Ready line = 17.3+ within major 17; v16.4.0 throws on muxed contract addresses and is not Ready; migration guides: https://stellar.github.io/js-stellar-sdk/migration/00-migration)
- https://github.com/stellar/go-stellar-sdk/releases
- https://github.com/StellarCN/py-stellar-base/blob/main/CHANGELOG.md
- https://github.com/kommitters/stellar_sdk/releases
- https://github.com/stellar/stellar-xdr/releases

## Implementation references

- stellar-core PR implementing CAP-88: https://github.com/stellar/stellar-core/pull/5423
- stellar-xdr PR: https://github.com/stellar/stellar-xdr/pull/316

## Evidence policy

- Policy: a rule should ship only if its claim is supported by a listed
  source. That is a maintainer policy, not a mechanically enforced check.
- `SUR-1002` treats old production `stellar-xdr` as its only High/`static`
  dependency claim (still pattern evidence: it matters if that copy decodes
  ledger data). Non-Rust Ready verdicts exist only for JS 17.3+ within major
  17 and Go 0.8+ within 0.x. JS 16.4.0 predates; 16.4.1+/16.5+, other majors,
  prereleases, and Python/Elixir (no verified release in this dated registry)
  are manual-review/unknown — the tool does not guess a minimum.
- A manifest range is never treated as the resolved version; a lockfile
  resolution is preferred where the bounded search finds one. A JS npm
  constraint is evaluated whole (every `||` alternative and AND comparator)
  and is Ready only when every alternative admits only the verified line, so
  an unbounded `>=17.3.0` alone is manual-review; unsupported, invalid, or
  unsatisfiable Stellar constraints are errors (exit 2).
- This registry *should* be re-checked before each release; as of this
  correction the 2026-10 SDK entries above have not been, and are labelled
  with that date instead of being presented as current.

Implementation caveats (see `RULES.md` for the full list): JS constraints are
interval-evaluated over the modelled npm grammar, not resolved by a full
semver resolver (prerelease admission is not modelled); `peerDependencies`
is never read; Go reads `go.mod` directives only (`go.sum` never consulted);
yarn/pnpm/poetry/uv/mix locks are text heuristics; and an unsupported or
unintelligible Stellar declaration is an error (exit 2), not a finding. This registry has not been re-verified
since 2026-10.
