//! Source-reported reasons attached to the exact original report independently of how episodes group.
use super::{
    CollectionDescription, Deserialize, EngineIncident, OriginalIncidentDetail, ProviderIncident, Serialize, TS,
    TelemetryRecord,
};
use crate::telemetry::{DiagnosticOriginalCondition, DiagnosticSignal};
use culprit_mysql_knowledge::{diagnostic_incident::MysqlDiagnosticIncident, incidents::MysqlPurgedGtids};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum OriginalObservationVerdict {
    MysqlSourcePurgedGtids,
}
impl OriginalObservationVerdict {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::MysqlSourcePurgedGtids => Some(crate::engines::admission_ids::MYSQL),
        }
    }

    pub(in crate::telemetry) fn from_record(
        signal: &DiagnosticSignal,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Self> {
        Self::provider(signal)?.original_verdict(source, record)
    }

    fn provider(signal: &DiagnosticSignal) -> Option<&ProviderIncident> {
        let DiagnosticSignal::OriginalObservation {
            condition: DiagnosticOriginalCondition::Provider { incident }, ..
        } = signal
        else {
            return None;
        };
        Some(incident)
    }

    pub(in crate::telemetry) fn applies_to(self, signal: &DiagnosticSignal) -> bool {
        Self::provider(signal).and_then(|incident| self.subject(incident)).is_some()
    }

    fn subject(self, incident: &ProviderIncident) -> Option<MysqlPurgedGtids<'_>> {
        match (self, incident) {
            (
                Self::MysqlSourcePurgedGtids,
                ProviderIncident::Engine(EngineIncident::Mysql(MysqlDiagnosticIncident::ChannelStopped(failure))),
            ) => failure.purged_gtid_subject(),
            _ => None,
        }
    }

    pub fn detail(self, signal: &DiagnosticSignal) -> Option<OriginalIncidentDetail> {
        self.for_incident(Self::provider(signal)?)
    }

    pub(super) fn for_incident(self, incident: &ProviderIncident) -> Option<OriginalIncidentDetail> {
        let subject = self.subject(incident)?;
        Some(OriginalIncidentDetail {
            explanation: subject.explanation(),
            investigation: Some(subject.investigation()),
        })
    }
}

impl ProviderIncident {
    pub(super) fn original_verdict(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<OriginalObservationVerdict> {
        match (self, record) {
            (
                Self::Engine(EngineIncident::Mysql(MysqlDiagnosticIncident::ChannelStopped(_))),
                TelemetryRecord::Replication(row),
            ) => self.receiver_verdict(source, record, row),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OriginalObservationVerdict;

    #[test]
    fn mysql_purged_gtid_verdict_claims_mysql_engine_owner() {
        let mysql = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
        let postgres =
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        assert_eq!(mysql.admit_value(&OriginalObservationVerdict::MysqlSourcePurgedGtids), Ok(()));
        assert!(postgres.admit_value(&OriginalObservationVerdict::MysqlSourcePurgedGtids).is_err());
    }
}
