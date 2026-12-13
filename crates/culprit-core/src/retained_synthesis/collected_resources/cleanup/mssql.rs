use super::source_id;
use culprit_model::StateSourceCoverage;
use culprit_mssql::operations::reads::version_store;

pub(super) trait RetainedCleanupCoverage {
    fn accepts_retained_cleanup(&self, rows: &[&crate::Observation]) -> bool;
}

impl RetainedCleanupCoverage for StateSourceCoverage {
    fn accepts_retained_cleanup(&self, rows: &[&crate::Observation]) -> bool {
        match self.source.as_str() {
            source_id::OPEN_TRANSACTIONS => rows.iter().all(|row| {
                matches!(
                    row.body,
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlCleanupHorizon(_)
                    ))
                )
            }),
            source_id::PERSISTENT_VERSION_STORE => rows.iter().all(|row| {
                matches!(
                    row.body,
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlPersistentVersionStore(_)
                    ))
                )
            }),
            source_id::VERSION_STORE => rows.iter().all(|row| row.retained_version_store_bytes().is_some()),
            _ => false,
        }
    }
}

impl crate::Observation {
    pub(in crate::retained_synthesis) fn retained_version_store_bytes(&self) -> Option<f64> {
        let crate::ObservationBody::CounterSample(sample) = &self.body else { return None };
        if self.source != source_id::VERSION_STORE
            || self.key != sample.key
            || self.scope != sample.scope
            || self.identity.is_some()
            || self.window.is_some()
            || self.coverage.is_some()
        {
            return None;
        }
        version_store::bytes(sample)
    }
}

impl crate::ObservationBody {
    pub(super) fn is_retained_cleanup(&self) -> bool {
        matches!(
            self,
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlPersistentVersionStore(_)
            )) | crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCleanupHorizon(_)
            ))
        )
    }
}
