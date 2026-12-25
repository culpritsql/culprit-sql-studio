//! Culprit synthesis is derived evidence, never a native DMV population or authority for fresh actions.

#[cfg(test)]
use crate::ChangeEvent;
use crate::Finding;
use crate::telemetry::*;
pub use contract::DerivedIncident;
use culprit_model::error::Result;
use culprit_protocol::derived_diagnosis as contract;
#[cfg(test)]
use culprit_protocol::reports::incident_history_report::IncidentHistoryEntry;
pub type DerivedDiagnosis = contract::DerivedDiagnosis<Finding, crate::JobExecutionIdentity>;

pub type DerivedFinding = contract::DerivedFinding<Finding>;

impl contract::RecordedFinding for Finding {
    type Facts = crate::FindingFacts;

    fn advice_fragments(engine: &str) -> Option<culprit_model::AdviceFragmentSet> {
        culprit_portable_roster::advice_fragments_for_read(engine)
    }

    fn redact_for_profile(&self, profile: &culprit_model::Profile) -> Result<Self> {
        crate::redact::redact_finding_for_profile(self, profile)
    }

    fn make_room(&mut self, fits: &dyn Fn(&Self) -> bool) {
        culprit_checks::work_share::room::make_room(self, fits);
    }
}

/// Bind the retained change contract to the native scheduler identity union.
pub type DerivedChange = culprit_protocol::derived_diagnosis::DerivedChange<crate::JobExecutionIdentity>;

impl From<DerivedIncident> for TelemetryRecord {
    fn from(row: DerivedIncident) -> Self {
        Self::DerivedIncident(Box::new(row))
    }
}

impl From<DerivedFinding> for TelemetryRecord {
    fn from(row: DerivedFinding) -> Self {
        Self::DerivedFinding(Box::new(row))
    }
}

impl From<DerivedChange> for TelemetryRecord {
    fn from(row: DerivedChange) -> Self {
        Self::DerivedChange(Box::new(row))
    }
}

#[cfg(test)]
pub(crate) mod tests;
