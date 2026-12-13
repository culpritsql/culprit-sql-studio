//! Culprit synthesis is derived evidence, never a native DMV population or authority for fresh actions.

#[cfg(test)]
use crate::ChangeEvent;
use crate::Finding;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::DeliveryProblem;
#[cfg(test)]
use culprit_protocol::reports::incident_history_report::IncidentHistoryEntry;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;
mod records;
use culprit_mssql::plan_cache::runtime::CachedStatementContext;
use culprit_protocol::derived_diagnosis as contract;
pub use records::DerivedDiagnosis;

pub type DerivedFinding = contract::DerivedFinding<Finding>;

impl contract::RecordedFinding for Finding {
    type Facts = crate::FindingFacts;

    fn advice_fragments(engine: &str) -> Option<culprit_model::AdviceFragmentSet> {
        crate::engines::advice_fragments_for_read(engine)
    }

    fn redact_for_profile(&self, profile: &culprit_model::Profile) -> Result<Self> {
        crate::redact::redact_finding_for_profile(self, profile)
    }
}

/// Native session data and statement handles are the only host-specific query fields.
pub type DerivedCaller = contract::DerivedCaller<SessionNativeContext>;
pub type DerivedQueryIdentity = contract::DerivedQueryIdentity<CachedStatementContext>;
pub type DerivedIncidentQuery = contract::DerivedIncidentQuery<SessionNativeContext, CachedStatementContext>;
pub type DerivedIncident = contract::DerivedIncident<SessionNativeContext, CachedStatementContext>;
/// Bind the retained change contract to the native scheduler identity union.
pub type DerivedChange = culprit_protocol::derived_diagnosis::DerivedChange<crate::JobExecutionIdentity>;

fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::InvalidContract.error()
}
#[cfg(test)]
pub(crate) mod tests;
