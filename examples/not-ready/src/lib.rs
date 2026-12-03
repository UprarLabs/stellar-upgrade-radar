//! Pre-Protocol 30 address handling (SUR-1001).
//!
//! Validates a Stellar address by checking its first character against the
//! pre-CAP-84 prefix set. The set is missing `W` (muxed contract address,
//! CAP-84), so a valid W address is rejected as invalid.

fn valid_prefix(c: char) -> bool {
    ['G', 'M', 'C', 'B', 'X', 'T'].contains(&c)
}
