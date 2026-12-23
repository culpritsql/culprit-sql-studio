//! Bounded ADR metadata; missing capability, disabled ADR and unreadable data have different outcomes.
use crate::operations::persistent_versions::{MssqlPersistentVersionStore, MssqlVersionCleanupSweep};
use crate::row::{NativeRow, Val, boolean, integer, invalid_data, optional_count, optional_integer, optional_text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_time::native_time;
use culprit_model::{Counter, Result};
use culprit_protocol::CollectionStop;

pub const LAYOUT: &str = r#"SELECT CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition,
 CAST(SERVERPROPERTY('ProductMajorVersion') AS int) AS major,
 CASE WHEN OBJECT_ID(N'sys.dm_tran_persistent_version_store_stats') IS NOT NULL THEN 1 ELSE 0 END AS native_view,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.databases')
 AND name=N'is_accelerated_database_recovery_on') THEN 1 ELSE 0 END AS adr_column"#;
pub fn adr_query() -> String {
    crate::database_identity::catalog::bind(&format!(
        "SELECT CAST(is_accelerated_database_recovery_on AS int) AS adr FROM sys.databases WHERE {} OPTION(MAXDOP 1)",
        crate::database_identity::catalog::predicate("")
    ))
}
pub const STATISTICS: &str =
    "SELECT * FROM sys.dm_tran_persistent_version_store_stats WHERE database_id=DB_ID() OPTION(MAXDOP 1)";

/// None is a known unsupported feature or disabled ADR; errors never become absence or a zero size.
pub async fn read<R: SqlServerSession>(reader: &mut R) -> Result<Option<MssqlPersistentVersionStore>> {
    let layout = reader.query(LAYOUT, vec![], 2).await.map_err(ReadError::into_error)?;
    let [layout] = layout.as_slice() else { return Err(invalid_data()) };
    let edition = integer(layout, "edition")?;
    let major = optional_integer(layout, "major")?;
    if edition == 0 || major == Some(0) {
        return Err(invalid_data());
    }
    let cloud = crate::platform::EngineEdition::from_native(edition)?.is_managed();
    if !cloud && major.is_some_and(|major| major < 15) {
        return Ok(None);
    }
    if !boolean(layout, "native_view")? || !boolean(layout, "adr_column")? {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let adr = reader.query(&adr_query(), vec![], 2).await.map_err(ReadError::into_error)?;
    let [adr] = adr.as_slice() else { return Err(invalid_data()) };
    if !boolean(adr, "adr")? {
        return Ok(None);
    }
    let rows = reader.query(STATISTICS, vec![], 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    let sample = decode(row)?;
    if !sample.is_valid() {
        return Err(invalid_data());
    }
    Ok(Some(sample))
}
fn has(row: &NativeRow, name: &str) -> bool {
    row.columns().any(|(column, _)| column == name)
}
fn counter(row: &NativeRow, name: &str) -> Result<Option<Counter>> {
    if has(row, name) { Ok(optional_count(row, name)?) } else { Ok(None) }
}
fn native_sequence(row: &NativeRow, name: &str) -> Result<Option<String>> {
    match row.columns().find(|(column, _)| *column == name).map(|(_, value)| value) {
        None | Some(Val::Null) => Ok(None),
        Some(Val::Int(value)) => Ok(Some(value.to_string())),
        _ => Err(invalid_data()),
    }
}
fn local_time(row: &NativeRow, name: &str) -> Result<Option<String>> {
    if !has(row, name) {
        return Ok(None);
    }
    optional_text(row, name)?.map(|value| native_time(&value)).transpose()
}
fn cleanup(row: &NativeRow, start: &str, end: &str) -> Result<MssqlVersionCleanupSweep> {
    Ok(MssqlVersionCleanupSweep {
        started_without_offset: local_time(row, start)?,
        ended_without_offset: local_time(row, end)?,
    })
}
fn decode(row: &NativeRow) -> Result<MssqlPersistentVersionStore> {
    let mut columns = row.columns().map(|(name, _)| name.to_string()).collect::<Vec<_>>();
    columns.sort();
    Ok(MssqlPersistentVersionStore {
        available_columns: columns,
        filegroup_id: optional_integer(row, "pvs_filegroup_id")?.map(crate::row::narrow).transpose()?,
        off_row_kibibytes: optional_count(row, "persistent_version_store_size_kb")?,
        online_index_kibibytes: counter(row, "online_index_version_store_size_kb")?,
        aborted_transactions: counter(row, "current_aborted_transaction_count")?,
        oldest_active_transaction_id: native_sequence(row, "oldest_active_transaction_id")?,
        oldest_aborted_transaction_id: native_sequence(row, "oldest_aborted_transaction_id")?,
        minimum_transaction_timestamp: native_sequence(row, "min_transaction_timestamp")?,
        online_index_minimum_timestamp: native_sequence(row, "online_index_min_transaction_timestamp")?,
        secondary_low_water_mark: native_sequence(row, "secondary_low_water_mark")?,
        off_row_cleanup: cleanup(row, "offrow_version_cleaner_start_time", "offrow_version_cleaner_end_time")?,
        aborted_cleanup: cleanup(row, "aborted_version_cleaner_start_time", "aborted_version_cleaner_end_time")?,
        pages_skipped_for_secondaries: counter(row, "pvs_off_row_page_skipped_low_water_mark")?,
        pages_skipped_for_aborted_transactions: counter(row, "pvs_off_row_page_skipped_transaction_not_cleaned")?,
        pages_skipped_for_oldest_active_transaction: counter(row, "pvs_off_row_page_skipped_oldest_active_xdesid")?,
        pages_skipped_for_long_snapshot_scan: counter(row, "pvs_off_row_page_skipped_min_useful_xts")?,
        pages_skipped_for_online_index_rebuild: counter(row, "pvs_off_row_page_skipped_oldest_snapshot")?,
        pages_skipped_for_oldest_aborted_transaction: counter(row, "pvs_off_row_page_skipped_oldest_aborted_xdesid")?,
    })
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
