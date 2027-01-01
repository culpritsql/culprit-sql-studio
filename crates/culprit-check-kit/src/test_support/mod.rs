//! A small scan for a rule's own tests, so the package that decides a rule can also notice when it changes.
//!
//! [`ScanFixture::healthy`] is a scan with nothing wrong and nothing in it: every shared source was read, every
//! capability is there and the counters cover ten days. A test adds only the rows its rule reads.

mod anybody;
mod counted;
mod fixture;
mod incidents;
mod measurements;
mod plans;
mod reports;

pub use anybody::ANYBODY;
pub use counted::counted_for;
pub use culprit_model::test_support::profile;
pub use fixture::{FixtureScan, ScanFixture};
pub use incidents::{
    between_two_reads, extents, opens_from_its_limit_on, saved_cases, saved_conditions, saved_incidents, saved_signals,
    says_what_it_must,
};
pub use measurements::{Places, is_blanked, is_measured, places, signals_asked};
pub use plans::{plan_of, step};
pub use reports::{
    Run, assert_reports, checks_without_a_scan, claims_more, findings, findings_prepared, run, severity,
    unsorted_arguments, unsorted_in, unworded_finding, without_a_recipe,
};
