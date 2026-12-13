//! Cheap aggregated tempdb version-store space, attributable to this database, shared by app and export.
use crate::row::{integer, invalid_data, optional_integer};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::measurement::CounterUnit;
use culprit_model::native_counters::NativeCounterSample;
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
    Ok(gauge(value as u64))
}

fn gauge(kibibytes: u64) -> NativeCounterSample {
    NativeCounterSample::gauge(
        "tempdb-version-store",
        kibibytes,
        CounterUnit::Kibibytes,
        MeasurementScope::Database,
        "sys.dm_tran_version_store_space_usage",
        "reserved_space_kb",
    )
}

/// Historical samples use the same uninstanced database gauge as the live read.
/// Neither a matching unit nor the display name alone establishes its native meaning.
pub fn bytes(sample: &NativeCounterSample) -> Option<f64> {
    let value = sample.value.integer()?;
    (sample == &gauge(value)).then_some(value as f64 * 1024.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::native_counters::CounterNature;

    #[test]
    fn matches_only_exact_mssql_version_store_space_gauge() {
        let measured = gauge(42);
        assert!(measured.is_valid());
        assert_eq!(bytes(&measured), Some(42.0 * 1024.0));
        assert_eq!(bytes(&gauge(0)), Some(0.0));
        for other in [
            NativeCounterSample { scope: MeasurementScope::Server, ..measured.clone() },
            NativeCounterSample { key: "other".into(), ..measured.clone() },
            NativeCounterSample { native_object: "other".into(), ..measured.clone() },
            NativeCounterSample { native_name: "other".into(), ..measured.clone() },
            NativeCounterSample { native_instance: Some("other".into()), ..measured.clone() },
            NativeCounterSample { native_type: Some("other".into()), ..measured.clone() },
            NativeCounterSample { unit: CounterUnit::Bytes, ..measured.clone() },
            NativeCounterSample { nature: CounterNature::Cumulative, ..measured.clone() },
        ] {
            assert_eq!(bytes(&other), None);
        }
    }
}
