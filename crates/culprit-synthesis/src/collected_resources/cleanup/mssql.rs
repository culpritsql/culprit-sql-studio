use super::*;
pub(super) fn accepts(source: &str, rows: &[&culprit_core::Observation]) -> bool {
    match source {
        source_id::OPEN_TRANSACTIONS => rows.iter().all(|row| {
            matches!(
                row.body,
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlCleanupHorizon(_)
                ))
            )
        }),
        source_id::PERSISTENT_VERSION_STORE => rows.iter().all(|row| {
            matches!(
                row.body,
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlPersistentVersionStore(_)
                ))
            )
        }),
        source_id::VERSION_STORE => rows.iter().all(|row| {
            matches!(&row.body, culprit_core::ObservationBody::CounterSample(counter)
                        if counter.scope == culprit_core::MeasurementScope::Database
                            && counter.key == "tempdb-version-store"
                            && counter.unit == CounterUnit::Kibibytes
                            && counter.nature == CounterNature::Gauge
                            && counter.native_object == "sys.dm_tran_version_store_space_usage"
                            && counter.native_name == "reserved_space_kb")
        }),
        _ => false,
    }
}

pub(super) fn is_native_cleanup(fact: &culprit_core::ObservationBody) -> bool {
    matches!(
        fact,
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlPersistentVersionStore(_)
        )) | culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlCleanupHorizon(_)
        ))
    )
}
