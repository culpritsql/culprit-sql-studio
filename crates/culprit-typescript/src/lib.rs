//! `ts-rs` for the packages whose types the interface reads. They all name it `ts_rs`.
//!
//! Its derive writes nearly half of what the compiler reads of the model and the protocol, and only
//! `dev/generated_bindings.py` needs that. So without the feature `contracts` the derive leaves nothing behind, and
//! [`writer`] takes out the code that writes the contracts.

pub use culprit_typescript_macros::writer;

#[cfg(not(feature = "contracts"))]
pub use culprit_typescript_macros::TS;

#[cfg(feature = "contracts")]
pub use real_ts_rs::*;
