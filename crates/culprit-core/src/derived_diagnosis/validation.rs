use super::{BTreeSet, DerivedDiagnosis, DerivedFinding, Result, invalid, label};
use culprit_model::derived_diagnosis::DerivedDiagnosisCounts;
use culprit_protocol::{
    DiagnosticEvidenceRef,
    derived_diagnosis::{
        DerivedCause, DerivedDiagnosisDescription, DerivedQuery,
        validation::{valid_context, valid_receipts, within_record_limit},
    },
};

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
