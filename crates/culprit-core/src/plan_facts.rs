//! Portable plan facts used by Core's capture and report adapters.

pub use culprit_model::plan::facts::*;

#[cfg(test)]
mod native_admission_tests;

#[cfg(test)]
mod legacy_owner_tests;
