//! Re-export shared wire reader plus PostgreSQL live-fixture acceptance tests.
pub use culprit_pgwire_host::read::*;

#[cfg(test)]
mod native_tests;
