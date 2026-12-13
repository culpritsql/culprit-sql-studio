//! Bind the owner-defined holder observations to the original host focus and receipt.

use crate::telemetry::ActivityObservation;
pub type PageTaskHolderFocus =
    culprit_mssql::request_work::page_waits::focus::holders::PageTaskHolderFocus<ActivityObservation>;
pub type MssqlPageTaskHolder =
    culprit_mssql::request_work::page_waits::holders::MssqlPageTaskHolder<ActivityObservation>;
pub type MssqlPageTaskHolderPoint =
    culprit_mssql::request_work::page_waits::holders::MssqlPageTaskHolderPoint<ActivityObservation>;
pub type PageTaskHolderObservation =
    culprit_mssql::request_work::page_waits::holders::PageTaskHolderObservation<ActivityObservation>;

#[cfg(test)]
mod tests;
