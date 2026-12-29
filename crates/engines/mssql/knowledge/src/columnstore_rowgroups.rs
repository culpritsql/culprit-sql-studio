//! A selected disk-based columnstore read over a qualified database and an exact catalog target.

use culprit_model::{
    Counter, EngineId, MeasurementScope, ObservationBounds, OwnerVisitor, OwnerWalkResult, Result, StateSourceCoverage,
    UtcInstant, locate_error,
};
use culprit_mssql_portable::ID;
use culprit_protocol::{CollectionStop, NativeReadContext, own_rows::HostRow, saved_report::OwnRead};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    SqlServerVersion,
    authority::{invalid, native_clock, native_id},
    catalog::reads::columnstore_rowgroups::ColumnstoreRowgroups,
    facts::snapshot::{FactIn, OwnSource},
    operations::qualified_local_database,
    reads::{Original, ReadRow, Shared, Target, Texts, is_of, lent, original},
};

mod render;
pub use render::{ColumnstoreRowgroupEntry, ColumnstoreRowgroupReport};

pub fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<ColumnstoreRowgroupReport> {
    lent::<ColumnstoreRowgroups, Row, _>(read, render::explain)
}

/// `sys.indexes.type` values for clustered (5) and nonclustered (6) columnstore indexes.
pub const fn is_columnstore_index_type(index_type: u8) -> bool {
    matches!(index_type, 5 | 6)
}

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.columnstore_rowgroups.title"));

pub const SOURCE: &str = crate::read_sources::catalog::COLUMNSTORE_ROWGROUPS.id;
pub const MAX_ROWS: u32 = 128;

pub const fn available(version: SqlServerVersion) -> bool {
    version.supports_catalog() && version.engine_edition().supports_current_type_schema(Some(version.major.get()))
}

pub use culprit_mssql_portable::reports::columnstore::MssqlColumnstoreTarget;

/// An index of a table, or one of its partitions.
impl Target for MssqlColumnstoreTarget {
    fn can_be_asked(&self) -> bool {
        self.table.can_be_asked()
            && native_id(self.index_id)
            && native_clock(&self.table_modified_without_offset)
            && self.partition_number.is_none_or(native_id)
    }

    fn database_id(&self) -> u32 {
        self.table.database_id
    }

    fn key(&self) -> Result<String> {
        if !self.can_be_asked() {
            return invalid();
        }
        serde_json::to_vec(self)
            .map(|bytes| culprit_model::plan::digest(&bytes))
            .map_err(|_| CollectionStop::InvalidPage.error())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = ID, validate = Self::validate_admission)]
pub struct MssqlColumnstoreRowgroup {
    pub context: NativeReadContext,
    pub target: MssqlColumnstoreTarget,
    pub observed_at: String,
    pub partition_number: u32,
    /// Memory-optimized tails (-1) are outside this disk-based source.
    pub row_group_id: u32,
    pub index_type: u8,
    #[serde(deserialize_with = "Option::deserialize")]
    pub delta_store_hobt_id: Option<String>,
    /// Native state: 0 invisible, 1 open, 2 closed, 3 compressed, 4 tombstone.
    pub state: u8,
    /// NULL is an unknown value, never a measured zero.
    #[serde(deserialize_with = "Option::deserialize")]
    pub total_rows: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub deleted_rows: Option<Counter>,
    /// Excludes metadata and shared dictionaries. NCCI deleted rows also omit the separate delete buffer.
    #[serde(deserialize_with = "Option::deserialize")]
    pub size_bytes: Option<Counter>,
}
impl MssqlColumnstoreRowgroup {
    fn validate_admission(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    pub fn is_valid(&self) -> bool {
        qualified_local_database(&self.context)
            && self.target.can_be_asked()
            && self.native_row().is_ok_and(|row| row.valid_for(&self.target, self.index_type))
            && ObservationBounds::new(&self.context.observed_from, &self.context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
    }

    fn native_row(&self) -> Result<ColumnstoreRowgroup> {
        Ok(ColumnstoreRowgroup {
            database_id: self.target.table.database_id,
            object_id: self.target.table.object_id,
            index_id: self.target.index_id,
            partition_number: self.partition_number,
            row_group_id: self.row_group_id,
            index_type: self.index_type,
            observed_at: UtcInstant::parse(&self.observed_at)?,
            delta_store_hobt_id: self.delta_store_hobt_id.as_deref().map(Counter::parse).transpose()?,
            state: self.state,
            total_rows: self.total_rows,
            deleted_rows: self.deleted_rows,
            size_bytes: self.size_bytes,
        })
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return invalid();
        }
        serde_json::to_vec(&(&self.target, self.partition_number, self.row_group_id))
            .map(|bytes| culprit_model::plan::digest(&bytes))
            .map_err(|_| CollectionStop::InvalidPage.error())
    }
}

impl ReadRow for MssqlColumnstoreRowgroup {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: MeasurementScope = MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        self.key()
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

/// How many row groups a capture had room for, and whether these are all.
pub fn coverage(records: u32, complete: bool) -> StateSourceCoverage {
    let mut coverage = StateSourceCoverage::observed(SOURCE.into(), records, complete);
    if !complete {
        coverage.stopped = Some(CollectionStop::RowLimit);
    }
    coverage
}

/// A row group as the server said it, before the end of its capture is known.
#[derive(Clone, Debug, PartialEq, Eq)]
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

impl ColumnstoreRowgroup {
    /// Whether the server can have said it about an index of this type.
    pub fn valid_for(&self, target: &MssqlColumnstoreTarget, index_type: u8) -> bool {
        self.database_id == target.table.database_id
            && self.object_id == target.table.object_id
            && self.index_id == target.index_id
            && native_id(self.partition_number)
            && target.partition_number.is_none_or(|partition| partition == self.partition_number)
            && self.row_group_id <= i32::MAX as u32
            && is_columnstore_index_type(self.index_type)
            && self.index_type == index_type
            && self.state <= 4
            && [self.delta_store_hobt_id, self.total_rows, self.deleted_rows, self.size_bytes]
                .into_iter()
                .flatten()
                .all(|count| count.get() <= i64::MAX as u64)
            && self.total_rows.zip(self.deleted_rows).is_none_or(|(total, deleted)| deleted <= total)
    }

    pub fn in_capture(&self, context: &NativeReadContext, target: &MssqlColumnstoreTarget) -> MssqlColumnstoreRowgroup {
        MssqlColumnstoreRowgroup {
            context: context.clone(),
            target: target.clone(),
            observed_at: self.observed_at.to_string(),
            partition_number: self.partition_number,
            row_group_id: self.row_group_id,
            index_type: self.index_type,
            delta_store_hobt_id: self.delta_store_hobt_id.map(String::from),
            state: self.state,
            total_rows: self.total_rows,
            deleted_rows: self.deleted_rows,
            size_bytes: self.size_bytes,
        }
    }
}

pub fn point_fits_source(point: &MssqlColumnstoreRowgroup, source: &impl OwnSource) -> bool {
    original::<ColumnstoreRowgroups, _>(source).is_ok_and(|read| read.contains(point))
}

/// Where and when a capture read the row groups.
pub fn recorded_context(source: &impl OwnSource) -> Result<NativeReadContext> {
    if !is_of::<ColumnstoreRowgroups, _>(source) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    original::<ColumnstoreRowgroups, _>(source).map(Original::into_context)
}

#[cfg(test)]
mod tests;
