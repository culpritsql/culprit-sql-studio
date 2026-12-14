//! The closed CPU reader binds authenticated captures to the two report operations.
mod interval;
mod profile;
pub(super) use interval::explain as compare_originals;
pub(super) use profile::explain as explain_profile;
