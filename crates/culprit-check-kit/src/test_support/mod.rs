//! A small scan for a rule's own tests, so the package that decides a rule can also notice when it changes.
//!
//! [`ScanFixture::healthy`] is a scan with nothing wrong and nothing in it: every shared source was read, every
//! capability is there and the counters cover ten days. A test adds only the rows its rule reads.

mod fixture;
mod plans;
pub mod profile;
mod reports;

pub use fixture::{FixtureScan, ScanFixture};
pub use plans::step;
pub use reports::{assert_reports, checks_without_a_scan, findings, severity};
