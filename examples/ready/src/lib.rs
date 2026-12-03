//! Protocol 30-ready example: no legacy address handling, no legacy XDR
//! header matching, no close-time-in-seconds assumption, and the SDK
//! dependency is at the first verified Protocol 30 release.

pub fn add(a: i32, b: i32) -> i32 {
    a + b
}
