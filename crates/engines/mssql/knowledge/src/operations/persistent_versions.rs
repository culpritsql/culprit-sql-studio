//! SQL Server's ADR statistics describe off-row storage and cleanup watermarks, not total row-version bytes.
use culprit_model::Counter;
use culprit_model::ids::valid_evidence_key as valid_key;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlVersionCleanupSweep {
    pub started_without_offset: Option<String>,
    pub ended_without_offset: Option<String>,
}
impl MssqlVersionCleanupSweep {
    fn is_valid(&self) -> bool {
        [&self.started_without_offset, &self.ended_without_offset]
            .into_iter()
            .flatten()
            .all(|value| valid_key(value) && value.len() <= 64)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlPersistentVersionStore {
    /// Columns present in the native result distinguish unavailable schema fields from native NULL values.
    pub available_columns: Vec<String>,
    pub filegroup_id: Option<u32>,
    /// Native off-row allocation; this does not include in-row versions.
    pub off_row_kibibytes: Option<Counter>,
    pub online_index_kibibytes: Option<Counter>,
    pub aborted_transactions: Option<Counter>,
    pub oldest_active_transaction_id: Option<String>,
    pub oldest_aborted_transaction_id: Option<String>,
    /// Native integer sequence timestamps, not clock times or elapsed durations.
    pub minimum_transaction_timestamp: Option<String>,
    pub online_index_minimum_timestamp: Option<String>,
    pub secondary_low_water_mark: Option<String>,
    pub off_row_cleanup: MssqlVersionCleanupSweep,
    pub aborted_cleanup: MssqlVersionCleanupSweep,
    pub pages_skipped_for_secondaries: Option<Counter>,
    /// Native minimum-threshold cleanup context; this is not evidence that aborted transactions retain PVS.
    pub pages_skipped_for_aborted_transactions: Option<Counter>,
    pub pages_skipped_for_oldest_active_transaction: Option<Counter>,
    pub pages_skipped_for_long_snapshot_scan: Option<Counter>,
    /// The native column is named `pvs_off_row_page_skipped_oldest_snapshot`.
    pub pages_skipped_for_online_index_rebuild: Option<Counter>,
    pub pages_skipped_for_oldest_aborted_transaction: Option<Counter>,
}
impl MssqlPersistentVersionStore {
    pub fn is_valid(&self) -> bool {
        let mut columns = std::collections::BTreeSet::new();
        !self.available_columns.is_empty()
            && self.available_columns.len() <= 128
            && self.available_columns.iter().all(|value| valid_key(value) && columns.insert(value))
            && [
                &self.oldest_active_transaction_id,
                &self.oldest_aborted_transaction_id,
                &self.minimum_transaction_timestamp,
                &self.online_index_minimum_timestamp,
                &self.secondary_low_water_mark,
            ]
            .into_iter()
            .flatten()
            .all(|value| value.len() <= 20 && value.parse::<i64>().is_ok())
            && self.off_row_cleanup.is_valid()
            && self.aborted_cleanup.is_valid()
            && self.values_have_native_columns()
    }

    fn values_have_native_columns(&self) -> bool {
        let present = |column: &str| self.available_columns.iter().any(|value| value == column);
        (self.filegroup_id.is_none() || present("pvs_filegroup_id"))
            && self.recorded_columns().all(|(column, _)| present(column))
    }

    /// The field names used for provenance checks are the names shown on the original measurements.
    pub(crate) fn recorded_columns(&self) -> impl Iterator<Item = (&'static str, String)> {
        [
            ("persistent_version_store_size_kb", self.off_row_kibibytes.map(String::from)),
            ("online_index_version_store_size_kb", self.online_index_kibibytes.map(String::from)),
            ("current_aborted_transaction_count", self.aborted_transactions.map(String::from)),
            ("oldest_active_transaction_id", self.oldest_active_transaction_id.clone()),
            ("oldest_aborted_transaction_id", self.oldest_aborted_transaction_id.clone()),
            ("min_transaction_timestamp", self.minimum_transaction_timestamp.clone()),
            ("online_index_min_transaction_timestamp", self.online_index_minimum_timestamp.clone()),
            ("secondary_low_water_mark", self.secondary_low_water_mark.clone()),
            ("pvs_off_row_page_skipped_low_water_mark", self.pages_skipped_for_secondaries.map(String::from)),
            (
                "pvs_off_row_page_skipped_transaction_not_cleaned",
                self.pages_skipped_for_aborted_transactions.map(String::from),
            ),
            (
                "pvs_off_row_page_skipped_oldest_active_xdesid",
                self.pages_skipped_for_oldest_active_transaction.map(String::from),
            ),
            ("pvs_off_row_page_skipped_min_useful_xts", self.pages_skipped_for_long_snapshot_scan.map(String::from)),
            ("pvs_off_row_page_skipped_oldest_snapshot", self.pages_skipped_for_online_index_rebuild.map(String::from)),
            (
                "pvs_off_row_page_skipped_oldest_aborted_xdesid",
                self.pages_skipped_for_oldest_aborted_transaction.map(String::from),
            ),
            ("offrow_version_cleaner_start_time", self.off_row_cleanup.started_without_offset.clone()),
            ("offrow_version_cleaner_end_time", self.off_row_cleanup.ended_without_offset.clone()),
            ("aborted_version_cleaner_start_time", self.aborted_cleanup.started_without_offset.clone()),
            ("aborted_version_cleaner_end_time", self.aborted_cleanup.ended_without_offset.clone()),
        ]
        .into_iter()
        .filter_map(|(column, value)| value.map(|value| (column, value)))
    }
}

pub fn off_row_signal(sample: &MssqlPersistentVersionStore) -> Option<culprit_model::resources::Signal> {
    if !sample.is_valid() {
        return None;
    }
    let bytes = sample.off_row_kibibytes?.get() as f64 * 1024.0;
    // Storage alone has no universal pressure threshold; this is a measurement, never an independent alarm.
    let mut signal = culprit_model::resources::Signal::new(
        culprit_model::resources::signal_id::PERSISTENT_VERSION_STORE,
        culprit_model::message!("provider.mssql.persistent_version_store.off_row"),
        bytes,
        culprit_model::resources::SignalUnit::Bytes,
        culprit_model::SignalScope::Now,
    );
    signal.measurement_scope = Some(culprit_model::MeasurementScope::Database);
    Some(signal)
}

#[cfg(test)]
mod tests;
