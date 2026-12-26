//! The server's own reason, attached to the exact original report independently of how episodes group.
use super::{
    CollectionDescription, OriginalObservationVerdict, ProviderIncident, ProviderIncidentSource, TelemetryRecord, own,
};
use crate::telemetry::{DiagnosticOriginalCondition, DiagnosticSignal};
use culprit_protocol::own_incidents::IncidentDetail;

impl OriginalObservationVerdict {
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
        self.detail(signal).is_some()
    }

    pub fn detail(self, signal: &DiagnosticSignal) -> Option<IncidentDetail> {
        self.for_incident(Self::provider(signal)?)
    }

    pub(super) fn for_incident(self, incident: &ProviderIncident) -> Option<IncidentDetail> {
        let ProviderIncident::Engine(incident) = incident else { return None };
        incident.explained_by(&self)
    }
}

impl ProviderIncident {
    /// It counts only if the same row shows this incident again.
    pub(super) fn original_verdict(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<OriginalObservationVerdict> {
        let Self::Engine(incident) = self else { return None };
        let verdict = own::rules_of(&source.target.engine())?.verdict(incident, source, record)?;
        let (family, _) = ProviderIncidentSource::classify(source)?;
        Self::from_record(family, source, record).filter(|shown| self.shows_again(shown)).map(|_| verdict)
    }
}

#[cfg(test)]
mod tests {
    use super::OriginalObservationVerdict;
    use culprit_mysql_knowledge::incidents::MysqlVerdict;

    #[test]
    fn mysql_purged_gtid_verdict_claims_mysql_engine_owner() {
        let mysql = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
        let postgres =
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let verdict = OriginalObservationVerdict::from(MysqlVerdict::SourcePurgedGtids);
        assert_eq!(mysql.admit_value(&verdict), Ok(()));
        assert!(postgres.admit_value(&verdict).is_err());
    }
}
