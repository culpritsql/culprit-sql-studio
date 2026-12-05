//! Statistics properties are observations, not a guarantee that every catalog entry has a readable blob.
use super::valid_counter;
use crate::row::{NativeRow, boolean, integer, invalid_data, optional_counter, optional_integer, optional_text, text};
use culprit_model::{Result, plan::digest, time::valid_reset};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlStatisticsSnapshot {
    pub table: MssqlObjectIdentity,
    pub schema: String,
    pub table_name: String,
    pub statistics_id: u32,
    pub name: String,
    pub auto_created: bool,
    pub user_created: bool,
    pub no_recompute: bool,
    pub memory_optimized: bool,
    pub properties_available: bool,
    pub last_updated_without_offset: Option<String>,
    pub rows: Option<String>,
    pub rows_sampled: Option<String>,
    pub histogram_steps: Option<u32>,
    pub unfiltered_rows: Option<String>,
    /// Modifications of the leading column; on memory-optimized tables the native counter covers the table.
    pub modifications: Option<String>,
    /// A local statistics-update time alone cannot establish a UTC epoch or exclude other native resets.
    pub modifications_reset: culprit_model::ResetMarker,
}
impl MssqlStatisticsSnapshot {
    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.table, self.statistics_id))
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn is_valid(&self) -> bool {
        let counters = [&self.rows, &self.rows_sampled, &self.unfiltered_rows, &self.modifications];
        self.table.is_valid()
            && self.statistics_id > 0
            && [&self.schema, &self.table_name, &self.name]
                .into_iter()
                .all(|name| !name.is_empty() && name.len() <= 2048)
            && counters.into_iter().flatten().all(|value| valid_counter(value))
            && self.last_updated_without_offset.as_deref().is_none_or(culprit_model::time::valid_local_time)
            && valid_reset(&self.modifications_reset)
            && (self.properties_available
                || (counters.into_iter().all(Option::is_none)
                    && self.last_updated_without_offset.is_none()
                    && self.histogram_steps.is_none()))
    }
}

impl MssqlStatisticsSnapshot {
    pub fn decode(row: &NativeRow) -> Result<MssqlStatisticsSnapshot> {
        let narrow = |field| integer(row, field)?.try_into().map_err(|_| invalid_data());
        let value = MssqlStatisticsSnapshot {
            table: super::object_identity(row, "object_id", "created_without_offset")?,
            schema: text(row, "schema_name")?,
            table_name: text(row, "table_name")?,
            statistics_id: narrow("stats_id")?,
            name: text(row, "stats_name")?,
            auto_created: boolean(row, "auto_created")?,
            user_created: boolean(row, "user_created")?,
            no_recompute: boolean(row, "no_recompute")?,
            memory_optimized: boolean(row, "is_memory_optimized")?,
            properties_available: boolean(row, "properties_available")?,
            last_updated_without_offset: optional_text(row, "last_updated_without_offset")?,
            rows: optional_counter(row, "rows")?,
            rows_sampled: optional_counter(row, "rows_sampled")?,
            histogram_steps: optional_integer(row, "steps")?
                .map(|value| value.try_into().map_err(|_| invalid_data()))
                .transpose()?,
            unfiltered_rows: optional_counter(row, "unfiltered_rows")?,
            modifications: optional_counter(row, "modification_counter")?,
            modifications_reset: culprit_model::ResetMarker::Unknown,
        };
        if !value.is_valid() {
            return Err(invalid_data());
        }
        Ok(value)
    }
}
