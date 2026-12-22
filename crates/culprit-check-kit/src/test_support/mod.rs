//! A small scan for a rule's own tests, so the package that decides a rule can also notice when it changes.
//!
//! [`ScanFixture::healthy`] is a scan with nothing wrong and nothing in it: every shared source was read, every
//! capability is there and the counters cover ten days. A test adds only the rows its rule reads.

mod fixture;
pub mod profile;

pub use fixture::{FixtureScan, ScanFixture};
