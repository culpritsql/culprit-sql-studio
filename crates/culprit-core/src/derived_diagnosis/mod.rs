//! Culprit synthesis is derived evidence, never a native DMV population or authority for fresh actions.

#[cfg(test)]
use crate::ChangeEvent;
use crate::Finding;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::reports::incident_history_report::IncidentHistoryEntry;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;
mod messages;
mod records;
mod redaction;
mod validation;
use culprit_model::derived_diagnosis::valid_derived_label as label;
use culprit_mssql::plan_cache::runtime::CachedStatementContext;
use culprit_protocol::derived_diagnosis as contract;
use culprit_protocol::derived_diagnosis::valid_derived_utc as utc;
pub use records::{DerivedDiagnosis, DerivedFinding, DerivedIncident};

/// Native session data and statement handles are the only host-specific query fields.
pub type DerivedCaller = contract::DerivedCaller<SessionNativeContext>;
pub type DerivedQueryIdentity = contract::DerivedQueryIdentity<CachedStatementContext>;
pub type DerivedIncidentQuery = contract::DerivedIncidentQuery<SessionNativeContext, CachedStatementContext>;
/// Bind the retained change contract to the native scheduler identity union.
pub type DerivedChange = culprit_protocol::derived_diagnosis::DerivedChange<crate::JobExecutionIdentity>;

fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::InvalidContract.error()
}
#[cfg(test)]
pub(crate) mod tests;
