//! Bind the native page evidence to the exact host capture.
use crate::telemetry::ActivityObservation;

mod holders;
mod writers;
pub use holders::{MssqlPageTaskHolder, MssqlPageTaskHolderPoint, PageTaskHolderFocus, PageTaskHolderObservation};
pub use writers::{PageWaitWriterCandidate, PageWaitWriterFocus, PageWaitWriterObservation};

pub type PageWaitObservation = culprit_mssql::request_work::page_waits::PageWaitObservation<ActivityObservation>;
pub type PageWaitSnapshot = culprit_mssql::request_work::page_waits::PageWaitSnapshot<ActivityObservation>;

#[cfg(test)]
mod tests;
