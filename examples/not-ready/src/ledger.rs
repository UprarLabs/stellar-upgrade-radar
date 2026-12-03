//! Pre-Protocol 30 ledger handling.
//!
//! `decode_value` matches only the legacy `StellarValue` variants (SUR-1003):
//! it has no arm for the Protocol 30 (CAP-88) ledger header, so a node
//! returning the new header shape falls through silently.
//!
//! `ledger_advanced` assumes ledger close times are whole seconds
//! (SUR-1004). Protocol 30 (CAP-88) close times are millisecond-precise, so
//! "one ledger later means at least one second" no longer holds.

fn decode_value(v: &StellarValueType) {
    match v {
        StellarValueType::StellarValueSigned => emit(),
        StellarValueType::StellarValueEmptyTxSet => emit(),
    }
}

fn ledger_advanced(prev_close_time: u64, cur_close_time: u64) -> bool {
    // one ledger later means at least one second
    cur_close_time - prev_close_time >= 1 // must be >= 1 second
}

fn emit() {}
