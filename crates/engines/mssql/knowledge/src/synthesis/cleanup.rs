//! SQL Server retained cleanup counter qualification.
use culprit_model::{MeasurementScope, measurement::CounterUnit, native_counters::CounterNature};

/// Whether a native counter sample matches SQL Server's `sys.dm_tran_version_store_space_usage`
/// `reserved_space_kb` database gauge (`tempdb-version-store`).
pub fn is_version_store_space_counter(
    scope: MeasurementScope,
    key: &str,
    unit: CounterUnit,
    nature: CounterNature,
    native_object: &str,
    native_name: &str,
) -> bool {
    scope == MeasurementScope::Database
        && key == "tempdb-version-store"
        && unit == CounterUnit::Kibibytes
        && nature == CounterNature::Gauge
        && native_object == "sys.dm_tran_version_store_space_usage"
        && native_name == "reserved_space_kb"
}

#[cfg(test)]
mod tests {
    use super::is_version_store_space_counter;
    use culprit_model::{MeasurementScope, measurement::CounterUnit, native_counters::CounterNature};

    #[test]
    fn matches_only_exact_mssql_version_store_space_gauge() {
        assert!(is_version_store_space_counter(
            MeasurementScope::Database,
            "tempdb-version-store",
            CounterUnit::Kibibytes,
            CounterNature::Gauge,
            "sys.dm_tran_version_store_space_usage",
            "reserved_space_kb",
        ));
        assert!(!is_version_store_space_counter(
            MeasurementScope::Server,
            "tempdb-version-store",
            CounterUnit::Kibibytes,
            CounterNature::Gauge,
            "sys.dm_tran_version_store_space_usage",
            "reserved_space_kb",
        ));
    }
}
