//! A selected disk-based columnstore read over a qualified database and an exact catalog target.

use std::collections::BTreeSet;

use culprit_model::{Counter, Error, ErrorCode, ObservationBounds, Result, UtcInstant, plan_names::SqlIdent};
use culprit_mssql_portable::{ID, plan::MssqlObjectIdentity};
use culprit_protocol::{CollectionStop, NativeReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    SqlServerVersion,
    authority::{changed, invalid, native_clock, native_id, ordered, within},
    declared_read::{ReadRoute, ScanPolicy},
};

pub const SOURCE: &str = "columnstore rowgroups";
pub const MAX_ROWS: u32 = 128;
pub const SCAN: ScanPolicy = ScanPolicy::Never;

pub const fn available(version: SqlServerVersion, route: ReadRoute) -> bool {
    SCAN.allows(route) && (version.major >= 13 || matches!(version.edition, 5 | 8))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct ColumnstoreTarget {
    pub schema: SqlIdent,
    pub table: MssqlObjectIdentity,
    pub table_modified_without_offset: String,
    pub index_id: u32,
    /// None selects every partition of this index. Each returned row still has an exact partition.
    pub partition_number: Option<u32>,
}

impl ColumnstoreTarget {
    pub fn is_valid(&self) -> bool {
        self.table.is_valid()
            && native_id(self.table.database_id)
            && native_id(self.table.object_id)
            && native_id(self.index_id)
            && native_clock(&self.table_modified_without_offset)
            && self.partition_number.is_none_or(native_id)
    }
}

/// Read from the native table/index metadata probe, independently of the selected target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct ColumnstoreTargetProbe {
    pub target: ColumnstoreTarget,
    pub observed_at: UtcInstant,
    pub index_type: u8,
    pub can_view_definition: Option<bool>,
    pub partition_present: bool,
    pub layout_available: bool,
    pub memory_optimized: bool,
}

impl ColumnstoreTargetProbe {
    fn verify(&self, selected: &ColumnstoreTarget) -> Result<()> {
        if &self.target != selected {
            return changed();
        }
        match self.can_view_definition {
            Some(true) => {}
            Some(false) => {
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    culprit_model::t!("provider.mssql.columnstore_rowgroups.view_definition"),
                ));
            }
            None => return Err(CollectionStop::SourceUnavailable.error()),
        }
        if !matches!(self.index_type, 5 | 6) || !self.layout_available || self.memory_optimized {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
        if !self.partition_present {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct ColumnstoreRowgroup {
    pub database_id: u32,
    pub object_id: u32,
    pub index_id: u32,
    pub partition_number: u32,
    pub row_group_id: u32,
    pub index_type: u8,
    pub observed_at: UtcInstant,
    pub delta_store_hobt_id: Option<Counter>,
    pub state: u8,
    pub total_rows: Option<Counter>,
    pub deleted_rows: Option<Counter>,
    pub size_bytes: Option<Counter>,
}

pub struct ColumnstoreWitness {
    owner: NativeReadContext,
    target: ColumnstoreTargetProbe,
    version: SqlServerVersion,
}

impl ColumnstoreWitness {
    pub fn bind(
        version: SqlServerVersion,
        owner: NativeReadContext,
        native_database_id: u32,
        selected: &ColumnstoreTarget,
        target: ColumnstoreTargetProbe,
    ) -> Result<Self> {
        if !available(version, ReadRoute::Selected) {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
        if !selected.is_valid() {
            return invalid();
        }
        if !owner.has_qualified_local_owner()
            || owner.target.database().is_none_or(|database| database.engine != ID)
            || owner.database_writable.is_none()
        {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        if native_database_id != selected.table.database_id
            || !ObservationBounds::new(&owner.observed_from, &owner.observed_until)
                .is_some_and(|bounds| bounds.contains(target.observed_at.as_str()))
        {
            return changed();
        }
        target.verify(selected)?;
        Ok(Self { owner, target, version })
    }

    /// Retain the admissible prefix only after checking independently decoded lookahead.
    pub fn retained_prefix<'a>(
        &self,
        rows: &'a [ColumnstoreRowgroup],
        limit: u32,
    ) -> Result<&'a [ColumnstoreRowgroup]> {
        if !(1..=MAX_ROWS).contains(&limit) || rows.len() > limit as usize + 1 {
            return Err(CollectionStop::RowLimit.error());
        }
        let end = UtcInstant::parse(&self.owner.observed_until)?;
        let mut keys = BTreeSet::new();
        for row in rows {
            if !self.matches_row(row)
                || !within(&row.observed_at, &self.target.observed_at, &end)
                || !keys.insert((row.partition_number, row.row_group_id))
            {
                return invalid();
            }
        }
        Ok(&rows[..rows.len().min(limit as usize)])
    }

    fn matches_row(&self, row: &ColumnstoreRowgroup) -> bool {
        let target = &self.target.target;
        row.database_id == target.table.database_id
            && row.object_id == target.table.object_id
            && row.index_id == target.index_id
            && native_id(row.partition_number)
            && target.partition_number.is_none_or(|partition| partition == row.partition_number)
            && row.row_group_id <= i32::MAX as u32
            && row.index_type == self.target.index_type
            && row.state <= 4
            && [row.delta_store_hobt_id, row.total_rows, row.deleted_rows, row.size_bytes]
                .into_iter()
                .flatten()
                .all(|count| count.get() <= i64::MAX as u64)
            && row.total_rows.zip(row.deleted_rows).is_none_or(|(total, deleted)| deleted <= total)
    }

    /// Invoke after the host's target recheck, on the same connection generation as the original read.
    pub fn recheck(
        &self,
        target: &ColumnstoreTargetProbe,
        after: &NativeReadContext,
        version: SqlServerVersion,
    ) -> Result<()> {
        target.verify(&self.target.target)?;
        if version != self.version
            || target.index_type != self.target.index_type
            || !self.owner.same_local_database_owner(after)
            || self.owner.database_writable != after.database_writable
            || ObservationBounds::new(&self.owner.observed_until, target.observed_at.as_str()).is_none()
            || ObservationBounds::new(target.observed_at.as_str(), &after.observed_until).is_none()
            || !ordered(&self.target.observed_at, &target.observed_at)
        {
            return changed();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
