//! The host binds its activity row to the SQL Server candidate and its acquired evidence.
use crate::telemetry::ActivityObservation;

pub type PageWaitWriterFocus =
    culprit_mssql::request_work::page_waits::focus::writers::PageWaitWriterFocus<ActivityObservation>;
pub type PageWaitWriterCandidate =
    culprit_mssql::request_work::page_waits::writers::PageWaitWriterCandidate<ActivityObservation>;
pub type PageWaitWriterObservation =
    culprit_mssql::request_work::page_waits::writers::PageWaitWriterObservation<ActivityObservation>;
