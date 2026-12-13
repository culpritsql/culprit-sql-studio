use super::{
    BTreeSet, DerivedChange, DerivedFinding, DerivedIncident, Deserialize, Result, Serialize, TS, TelemetryRecord,
    invalid,
};
use culprit_model::derived_diagnosis::DerivedDiagnosisCounts;
use culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct DerivedDiagnosis {
    pub description: DerivedDiagnosisDescription,
    pub incidents: Vec<DerivedIncident>,
    pub findings: Vec<DerivedFinding>,
    pub changes: Vec<DerivedChange>,
}
impl DerivedDiagnosis {
    /// The normal capture writer gets one closed family conversion, never arbitrary JSON or native facts.
    pub fn into_records(self) -> impl Iterator<Item = TelemetryRecord> {
        self.incidents
            .into_iter()
            .map(|row| TelemetryRecord::DerivedIncident(Box::new(row)))
            .chain(self.findings.into_iter().map(|row| TelemetryRecord::DerivedFinding(Box::new(row))))
            .chain(self.changes.into_iter().map(|row| TelemetryRecord::DerivedChange(Box::new(row))))
    }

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
