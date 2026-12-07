use super::source_id;
use culprit_model::StateSourceCoverage;
use culprit_mssql::synthesis::cleanup::is_version_store_space_counter;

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
            source_id::VERSION_STORE => rows.iter().all(|row| {
                matches!(&row.body, crate::ObservationBody::CounterSample(counter)
                if is_version_store_space_counter(
                    counter.scope,
                    &counter.key,
                    counter.unit,
                    counter.nature,
                    &counter.native_object,
                    &counter.native_name,
                ))
            }),
            _ => false,
        }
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
