//! Native index counters are observations of metadata-cache lifetime, not a proven restart epoch.
pub mod contention;
pub mod summary;

use super::valid_counter;
use crate::reads::{ReadRow, Shared, Texts};
use crate::row::{
    NativeRow, RowError, invalid_data, optional_boolean, optional_count, optional_integer, optional_text,
};
use culprit_model::{Counter, MeasurementScope, Result, measurement::CounterUnit, plan::digest};
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlIndexIdentity {
    pub database_id: u32,
    pub object_id: u32,
    pub index_id: u32,
    pub partition_number: u32,
    /// Native internal columnstore rowset discriminator; NULL means this is not an internal columnstore rowset.
    pub hobt_id: Option<String>,
}
impl MssqlIndexIdentity {
    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(self)
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
    fn is_valid(&self) -> bool {
        self.database_id > 0
            && self.object_id > 0
            && self.partition_number > 0
            && self.hobt_id.as_deref().is_none_or(valid_counter)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlIndexCounter {
    LeafGhosts,
    NonleafInserts,
    NonleafDeletes,
    NonleafUpdates,
    LeafPageMerges,
    NonleafPageMerges,
    LobFetchPages,
    LobFetchBytes,
    LobOrphansCreated,
    LobOrphansInserted,
    RowOverflowFetchPages,
    RowOverflowFetchBytes,
    ValuesPushedOffRow,
    ValuesPulledInRow,
    RowLocks,
    PageLocks,
    PageCompressionAttempts,
    PageCompressions,
    VersionsGeneratedInRow,
    VersionsGeneratedOffRow,
    GhostVersionsInRow,
    GhostVersionsOffRow,
    InsertOverGhostVersionsInRow,
    InsertOverGhostVersionsOffRow,
    CompactionAttempts,
    CompactionsCompleted,
    CompactionsSkipped,
    CompactionsIneligible,
    CompactionFailures,
    CompactionRowsMoved,
    CompactionPagesDeallocated,

    LeafInserts,
    LeafUpdates,
    LeafDeletes,
    LeafAllocations,
    NonleafAllocations,
    RangeScans,
    SingletonLookups,
    ForwardedFetches,
    RowLockWaits,
    RowLockWaitMs,
    PageLockWaits,
    PageLockWaitMs,
    PageLatchWaits,
    PageLatchWaitMs,
    PageIoLatchWaits,
    PageIoLatchWaitMs,
    TreePageLatchWaits,
    TreePageLatchWaitMs,
    TreePageIoLatchWaits,
    TreePageIoLatchWaitMs,
    LockEscalations,
    LockEscalationAttempts,
}
impl MssqlIndexCounter {
    pub fn unit(self) -> CounterUnit {
        match self {
            Self::RowLockWaitMs
            | Self::PageLockWaitMs
            | Self::PageLatchWaitMs
            | Self::PageIoLatchWaitMs
            | Self::TreePageLatchWaitMs
            | Self::TreePageIoLatchWaitMs => CounterUnit::Milliseconds,
            Self::LobFetchPages | Self::RowOverflowFetchPages => CounterUnit::Pages { bytes_per_page: 8192 },
            Self::LobFetchBytes | Self::RowOverflowFetchBytes => CounterUnit::Bytes,
            _ => CounterUnit::Count,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlIndexOperations {
    pub identity: MssqlIndexIdentity,
    pub schema: Option<String>,
    pub object: Option<String>,
    pub index: Option<String>,
    pub object_type: Option<String>,
    pub engine_internal: Option<bool>,
    pub leading_key_is_identity: Option<bool>,
    pub leading_key_default: Option<crate::catalog::defaults::DefaultGenerator>,
    pub optimize_for_sequential_key: Option<bool>,
    /// An absent key is an unavailable native column; a present NULL remains an unknown measurement.
    pub counters: BTreeMap<MssqlIndexCounter, Option<Counter>>,
    pub reset: culprit_model::ResetMarker,
}
impl MssqlIndexOperations {
    pub fn decode(
        row: &NativeRow,
        counters: impl IntoIterator<Item = (MssqlIndexCounter, &'static str)>,
    ) -> Result<Self, RowError> {
        let counters = counters
            .into_iter()
            .map(|(kind, column)| Ok((kind, optional_count(row, column)?)))
            .collect::<Result<_, RowError>>()?;
        let default =
            optional_text(row, "leading_default")?.as_deref().and_then(super::defaults::mssql_default_generator);
        let value = Self {
            identity: MssqlIndexIdentity {
                database_id: crate::row::code(row, "database_id")?,
                object_id: crate::row::code(row, "object_id")?,
                index_id: crate::row::code(row, "index_id")?,
                partition_number: crate::row::code(row, "partition_number")?,
                hobt_id: optional_integer(row, "hobt_id")?.map(|value| value.to_string()),
            },
            schema: optional_text(row, "schema_name")?,
            object: optional_text(row, "object_name")?,
            index: optional_text(row, "index_name")?,
            object_type: optional_text(row, "object_type")?,
            engine_internal: optional_boolean(row, "engine_internal")?,
            leading_key_is_identity: optional_boolean(row, "leading_identity")?,
            leading_key_default: default,
            optimize_for_sequential_key: optional_boolean(row, "optimize_sequential")?,
            counters,
            reset: culprit_model::ResetMarker::Unknown,
        };
        if !value.is_valid() {
            return Err(invalid_data().into());
        }
        Ok(value)
    }

    pub fn counter(&self, kind: MssqlIndexCounter) -> Option<Counter> {
        self.counters.get(&kind).copied().flatten()
    }
}

impl ReadRow for MssqlIndexOperations {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        self.identity.key()
    }

    fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && [&self.schema, &self.object, &self.index, &self.object_type]
                .into_iter()
                .all(|name| name.as_deref().is_none_or(|name| !name.is_empty() && name.len() <= 2048))
            && matches!(self.reset, culprit_model::ResetMarker::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;

    #[test]
    fn index_row_decoding_preserves_selected_zero_null_and_unselected_counters() {
        let row = NativeRow::new([
            ("database_id", Val::Int(5)),
            ("object_id", Val::Int(100)),
            ("index_id", Val::Int(1)),
            ("partition_number", Val::Int(1)),
            ("hobt_id", Val::Null),
            ("schema_name", Val::Text("dbo".into())),
            ("object_name", Val::Text("orders".into())),
            ("index_name", Val::Text("ix_orders".into())),
            ("object_type", Val::Text("U".into())),
            ("engine_internal", Val::Bool(false)),
            ("leading_identity", Val::Bool(false)),
            ("leading_default", Val::Null),
            ("optimize_sequential", Val::Null),
            ("row_lock_wait_count", Val::Int(0)),
            ("row_lock_wait_in_ms", Val::Null),
        ]);
        let layout = [
            (MssqlIndexCounter::RowLockWaits, "row_lock_wait_count"),
            (MssqlIndexCounter::RowLockWaitMs, "row_lock_wait_in_ms"),
        ];
        let observation = MssqlIndexOperations::decode(&row, layout).unwrap();
        assert_eq!(observation.counter(MssqlIndexCounter::RowLockWaits), Some(Counter::new(0)));
        assert_eq!(observation.counters.get(&MssqlIndexCounter::RowLockWaitMs), Some(&None));
        assert!(!observation.counters.contains_key(&MssqlIndexCounter::LeafInserts));
        assert!(MssqlIndexOperations::decode(&row, [(MssqlIndexCounter::LeafInserts, "leaf_insert_count")]).is_err());
    }

    #[test]
    fn index_counter_identity_preserves_partition_rowset_and_unknown_reset() {
        let mut row = MssqlIndexOperations {
            identity: MssqlIndexIdentity {
                database_id: 5,
                object_id: 100,
                index_id: 0,
                partition_number: 1,
                hobt_id: Some("9007199254740993".into()),
            },
            schema: None,
            object: None,
            index: None,
            object_type: None,
            engine_internal: None,
            leading_key_is_identity: None,
            leading_key_default: None,
            optimize_for_sequential_key: None,
            counters: BTreeMap::from([
                (MssqlIndexCounter::ForwardedFetches, Some(Counter::new(0))),
                (MssqlIndexCounter::RowLockWaitMs, None),
            ]),
            reset: culprit_model::ResetMarker::Unknown,
        };
        assert!(row.is_valid());
        assert_eq!(row.counter(MssqlIndexCounter::ForwardedFetches), Some(Counter::new(0)));
        assert_eq!(row.counter(MssqlIndexCounter::RowLockWaitMs), None);
        let key = row.identity.key().unwrap();
        row.identity.partition_number = 2;
        assert_ne!(row.identity.key().unwrap(), key);
        row.identity.partition_number = 1;
        row.identity.hobt_id = None;
        assert_ne!(row.identity.key().unwrap(), key);
        assert!(row.is_valid());
        row.reset = culprit_model::ResetMarker::At("2020-01-01T00:00:00Z".into());
        assert!(!row.is_valid(), "server startup does not establish this metadata-cache lifetime");
    }
}
