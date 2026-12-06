use super::{ObservationBody, source_id};
use crate::Observation;
use crate::telemetry::{CounterNature, CounterUnit};
use culprit_model::StateSourceCoverage;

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
                            if counter.scope == crate::MeasurementScope::Database
                                && counter.key == "tempdb-version-store"
                                && counter.unit == CounterUnit::Kibibytes
                                && counter.nature == CounterNature::Gauge
                                && counter.native_object == "sys.dm_tran_version_store_space_usage"
                                && counter.native_name == "reserved_space_kb")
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
