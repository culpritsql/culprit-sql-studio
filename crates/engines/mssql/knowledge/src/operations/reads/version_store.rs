//! Cheap aggregated tempdb version-store space, attributable to this database, shared by app and export.
use crate::row::{integer, invalid_data, optional_integer};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::measurement::CounterUnit;
use culprit_model::native_counters::{CounterNature, NativeCounterSample};
use culprit_model::{MeasurementScope, Result};
pub mod persistent;

pub const SQL: &str = r#"SELECT COUNT_BIG(*) AS native_rows, COUNT_BIG(reserved_space_kb) AS known_rows,
 SUM(reserved_space_kb) AS reserved_space_kb
 FROM sys.dm_tran_version_store_space_usage WHERE database_id=DB_ID() OPTION(MAXDOP 1)"#;

pub async fn read<R: SqlServerSession>(reader: &mut R) -> Result<NativeCounterSample> {
    let rows = reader.query(SQL, vec![], 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    let total = integer(row, "native_rows")?;
    if integer(row, "known_rows")? != total {
        return Err(invalid_data());
    }
    let value = match (total, optional_integer(row, "reserved_space_kb")?) {
        (0, None) => 0,
        (1.., Some(value)) => value,
        _ => return Err(invalid_data()),
    };
    Ok(NativeCounterSample::gauge(
        "tempdb-version-store",
        value as u64,
        CounterUnit::Kibibytes,
        MeasurementScope::Database,
        "sys.dm_tran_version_store_space_usage",
        "reserved_space_kb",
    ))
}
pub fn bytes(sample: &NativeCounterSample) -> Option<f64> {
    (sample.is_valid()
        && sample.unit == CounterUnit::Kibibytes
        && sample.nature == CounterNature::Gauge
        && sample.scope == MeasurementScope::Database)
        .then(|| sample.value.integer().map(|value| value as f64 * 1024.0))
        .flatten()
}
