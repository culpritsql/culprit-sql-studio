//! Culprit synthesis is derived evidence, never a native DMV population or authority for fresh actions.

use crate::telemetry::*;
use crate::{ChangeEvent, Finding};
use culprit_model::error::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::reports::incident_history_report::IncidentHistoryEntry;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;
mod messages;
mod records;
pub use messages::{DerivedIncidentMessages, IncidentEvidenceMessages};
mod redaction;
mod validation;
use culprit_model::derived_diagnosis::valid_derived_label as label;
use culprit_protocol::derived_diagnosis::valid_derived_utc as utc;
pub use records::{
    DerivedCaller, DerivedChange, DerivedDiagnosis, DerivedFinding, DerivedIncident, DerivedIncidentQuery,
    DerivedQueryIdentity,
};
fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::InvalidContract.error()
}
#[cfg(test)]
pub(crate) mod tests;
