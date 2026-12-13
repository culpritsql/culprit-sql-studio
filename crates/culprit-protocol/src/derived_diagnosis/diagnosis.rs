//! One derived reply binds each row to the saved analysis, its original receipts
//! and its declared family counts. The host chooses only the native record types.
use super::{
    CachedStatementEvidence, DerivedChange, DerivedDiagnosisDescription, DerivedFinding, DerivedIncident,
    RecordedFinding,
};
use crate::DiagnosticEvidenceRef;
use culprit_model::{
    Result, derived_diagnosis::DerivedDiagnosisCounts, error_detail::DeliveryProblem, reports::jobs::NativeJobIdentity,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(
    deny_unknown_fields,
    bound(
        deserialize = "Session: Deserialize<'de> + Serialize, Cached: Deserialize<'de> + CachedStatementEvidence, F: RecordedFinding, Identity: Deserialize<'de>"
    )
)]
pub struct DerivedDiagnosis<Session, Cached, F, Identity> {
    pub description: DerivedDiagnosisDescription,
    pub incidents: Vec<DerivedIncident<Session, Cached>>,
    pub findings: Vec<DerivedFinding<F>>,
    pub changes: Vec<DerivedChange<Identity>>,
}

impl<Session, Cached, F, Identity> DerivedDiagnosis<Session, Cached, F, Identity> {
    pub fn empty(description: DerivedDiagnosisDescription) -> Self {
        Self { description, incidents: vec![], findings: vec![], changes: vec![] }
    }

    pub fn counts(&self) -> Option<DerivedDiagnosisCounts> {
        Some(DerivedDiagnosisCounts {
            incidents: self.incidents.len().try_into().ok()?,
            findings: self.findings.len().try_into().ok()?,
            changes: self.changes.len().try_into().ok()?,
        })
    }

    /// The canonical writer publishes incidents, findings, then changes.
    pub fn into_records<Row>(self) -> impl Iterator<Item = Row>
    where
        Row: From<DerivedIncident<Session, Cached>> + From<DerivedFinding<F>> + From<DerivedChange<Identity>>,
    {
        self.incidents
            .into_iter()
            .map(Row::from)
            .chain(self.findings.into_iter().map(Row::from))
            .chain(self.changes.into_iter().map(Row::from))
    }
}

impl<Session: Serialize, Cached: CachedStatementEvidence, F: RecordedFinding, Identity: NativeJobIdentity>
    DerivedDiagnosis<Session, Cached, F, Identity>
{
    /// The reader must still authenticate each receipt against its selected original.
    pub fn referenced_evidence(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.incidents
            .iter()
            .flat_map(DerivedIncident::referenced_evidence)
            .chain(self.findings.iter().flat_map(DerivedFinding::referenced_evidence))
            .chain(self.changes.iter().flat_map(DerivedChange::referenced_evidence))
    }

    pub fn validate(&self) -> Result<()> {
        if !self.description.is_valid()
            || self.counts() != Some(self.description.counts)
            || !self.incidents.iter().all(|row| row.fits_description(&self.description))
            || !self.findings.iter().all(|row| row.fits_description(&self.description))
            || !self.changes.iter().all(|row| row.fits_description(&self.description))
            || !self.description.complete_job_events(&self.changes)
            || !unique(self.incidents.iter().map(DerivedIncident::key))
            || !unique(self.findings.iter().map(DerivedFinding::key))
            || !unique(self.changes.iter().map(DerivedChange::key))
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Ok(())
    }
}

fn unique(mut keys: impl Iterator<Item = String>) -> bool {
    let mut seen = BTreeSet::new();
    keys.all(|key| seen.insert(key))
}
