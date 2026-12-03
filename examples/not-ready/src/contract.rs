//! Pre-Protocol 30 contract entry points (SUR-1005, SUR-1006).
//!
//! `transfer` takes a plain `Address` (SUR-1005): a caller passing a muxed
//! (W) address is rejected, so the contract cannot receive from muxed
//! accounts after CAP-84.
//!
//! `set_muxed` stores a muxed address as a storage key (SUR-1006): CAP-84
//! requires muxed addresses to be converted before use as a key.

// Contract entry point taking a plain `Address`: rejects a W address (CAP-84).
#[contractimpl]
impl Token {
    pub fn transfer(env: Env, to: Address, amount: i128) -> Result<(), Error> {
        Ok(())
    }
}

// CAP-84: a muxed contract address must not appear in a storage key.
pub fn set_muxed(env: Env, who: MuxedAddress) {
    env.storage().persistent().set(&who, &1u32);
}
