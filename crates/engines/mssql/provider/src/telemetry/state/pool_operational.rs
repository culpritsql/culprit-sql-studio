//! One elastic pool, which both the decoder's tests and Workspace read.
#[cfg(test)]
use super::*;
mod archive_fixture;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use archive_fixture::pool_operational_fixture;
#[cfg(test)]
pub(in crate::telemetry) use archive_fixture::{pool_subject, replies};
#[cfg(test)]
mod tests;
