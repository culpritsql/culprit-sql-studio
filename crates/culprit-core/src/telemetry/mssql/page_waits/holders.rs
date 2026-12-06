//! Bind the owner-defined holder observations to the original host focus and receipt.

use crate::telemetry::ActivityObservation;
mod focus;
pub use culprit_mssql::request_work::page_waits::holders::{
    MAX_PAGE_TASK_HOLDER_ROWS, MssqlPageTaskIdentity, PageTaskHolderRelation, PageTaskHolderTargetCheck,
};
pub use focus::PageTaskHolderFocus;
pub type MssqlPageTaskHolder =
    culprit_mssql::request_work::page_waits::holders::MssqlPageTaskHolder<ActivityObservation>;
pub type MssqlPageTaskHolderPoint =
    culprit_mssql::request_work::page_waits::holders::MssqlPageTaskHolderPoint<ActivityObservation>;
pub type PageTaskHolderObservation =
    culprit_mssql::request_work::page_waits::holders::PageTaskHolderObservation<ActivityObservation>;

#[cfg(test)]
mod tests;
