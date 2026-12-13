use super::{
    BTreeSet, DIAGNOSTICS_SOURCE, DerivedCaller, DerivedDiagnosis, DerivedFinding, DerivedIncident, Result, invalid,
    label, utc,
};
use culprit_model::{derived_diagnosis::DerivedDiagnosisCounts, time::ObservationBounds};
use culprit_protocol::synthesis_output_budget::incident_queries::{attribution, valid_saved_details};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    derived_diagnosis::{
        DerivedCause, DerivedDiagnosisDescription, DerivedQuery,
        validation::{valid_context, valid_prose, valid_receipts, within_record_limit},
    },
};

impl DerivedIncident {
    pub fn key(&self) -> String {
        self.entry.revision_id.clone()
    }
    pub fn is_valid(&self) -> bool {
        valid_context(&self.analysis_id, self.database.as_ref(), &self.display)
            && self.entry.matches_revision(&self.revision_reference, DIAGNOSTICS_SOURCE)
            && valid_prose(&self.victim_summary)
            && valid_prose(&self.developer_action)
            && valid_prose(&self.verification)
            && self.mechanism.as_deref().is_none_or(valid_prose)
            && self.has_recorded_wording()
            && valid_saved_details(&self.affected_queries, &self.culprit_queries, &self.candidate_queries)
            && self.attribution_status == attribution(&self.culprit_queries, &self.candidate_queries)
            && self.caller.as_ref().is_none_or(DerivedCaller::is_valid)
            && self.original_interval.as_ref().is_none_or(|interval| {
                label(&interval.native_id)
                    && utc(&interval.from)
                    && utc(&interval.until)
                    && ObservationBounds::new(&interval.from, &interval.until).is_some()
            })
            && within_record_limit(self)
    }
    pub fn fits_description(&self, description: &DerivedDiagnosisDescription) -> bool {
        self.is_valid()
            && self.analysis_id == description.analysis_id
            && self.display == description.display
            && description.contains_capture_for(&self.revision_reference)
            && self
                .affected_queries
                .iter()
                .chain(&self.culprit_queries)
                .chain(&self.candidate_queries)
                .all(|query| query.fits_description(description))
            && self.caller.as_ref().is_none_or(|caller| description.contains_capture_for(&caller.evidence))
    }
}
impl DerivedFinding {
    /// The one structural roster; each consumer still authenticates the exact original row independently.
    pub fn referenced_evidence(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.inputs
            .iter()
            .chain(self.query.iter().map(|query| &query.reference))
            .chain(self.cause.iter().flat_map(|cause| cause.evidence.iter()))
    }
    pub fn key(&self) -> String {
        self.finding.id.to_string()
    }
    pub fn is_valid(&self) -> bool {
        valid_context(&self.analysis_id, self.database.as_ref(), &self.display)
            && label(&self.finding.id)
            && label(&self.finding.check)
            && valid_receipts(&self.inputs)
            && self.finding.metrics.iter().all(|metric| metric.value.is_finite())
            && self.has_canonical_finding()
            && self.finding.impact.score.is_finite()
            && self.finding.impact.db_time_share.is_none_or(f64::is_finite)
            && self.finding.impact.time_ms_per_day.is_none_or(f64::is_finite)
            && self.query.as_ref().is_none_or(DerivedQuery::is_valid)
            && self.cause.as_ref().is_none_or(DerivedCause::is_valid)
            && within_record_limit(self)
    }
    pub fn fits_description(&self, description: &DerivedDiagnosisDescription) -> bool {
        self.is_valid()
            && self.analysis_id == description.analysis_id
            && self.display == description.display
            && self.referenced_evidence().all(|reference| description.contains_capture_for(reference))
    }
}
impl DerivedDiagnosis {
    pub fn validate(&self) -> Result<()> {
        let counts = DerivedDiagnosisCounts {
            incidents: self.incidents.len().try_into().map_err(|_| invalid())?,
            findings: self.findings.len().try_into().map_err(|_| invalid())?,
            changes: self.changes.len().try_into().map_err(|_| invalid())?,
        };
        let mut keys = BTreeSet::new();
        if !self.description.is_valid()
            || counts != self.description.counts
            || !self.incidents.iter().all(|row| row.fits_description(&self.description) && keys.insert((0, row.key())))
            || !self.findings.iter().all(|row| row.fits_description(&self.description) && keys.insert((1, row.key())))
            || !self.changes.iter().all(|row| row.fits_description(&self.description) && keys.insert((2, row.key())))
        {
            return Err(invalid());
        }
        Ok(())
    }
}
