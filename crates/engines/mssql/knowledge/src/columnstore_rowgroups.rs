//! A selected disk-based columnstore read over a qualified database and an exact catalog target.

use std::collections::BTreeSet;

use culprit_model::{
    Counter, EngineId, Error, ErrorCode, ObservationBounds, OwnerVisitor, OwnerWalkResult, Result, SharedResourceKind,
    StateSourceCoverage, UtcInstant, plan_names::SqlIdent,
};
use culprit_mssql_portable::{ID, plan::MssqlObjectIdentity};
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition, own_rows::HostRow, saved_report::OwnRead};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    SqlServerVersion,
    authority::{changed, invalid, native_clock, native_id, ordered, within},
    declared_read::{ReadRoute, ScanPolicy},
    facts::{
        MssqlFact,
        selected::{SelectedRead, lent_read, selected_read},
        snapshot::{FactIn, OwnSource},
    },
};

mod decode;
pub use decode::with_schema;
mod render;
pub use render::{ColumnstoreRowgroupEntry, ColumnstoreRowgroupRead, ColumnstoreRowgroupReport};
mod sql;
pub use sql::{ROWGROUPS, TARGET};

pub struct ColumnstoreFrame {
    pub context: NativeReadContext,
    pub target: MssqlColumnstoreTarget,
    pub index_type: u8,
    pub rows: Vec<MssqlColumnstoreRowgroup>,
    pub complete: bool,
}

impl ColumnstoreFrame {
    pub fn coverage(&self, records: u32) -> StateSourceCoverage {
        let mut coverage = StateSourceCoverage::observed(SOURCE.into(), records, self.complete);
        if !self.complete {
            coverage.stopped = Some(CollectionStop::RowLimit);
        }
        coverage
    }
}

pub fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<ColumnstoreRowgroupReport> {
    lent_read(read, |original| {
        let SelectedRead::ColumnstoreRowgroups(original) = original else { return invalid() };
        let points = read.rows.iter().map(|row| match row.own()? {
            MssqlFact::MssqlColumnstoreRowgroup(point) => Ok((row.sample.key, point.as_ref())),
            _ => invalid(),
        });
        original.explain(points, read.is_complete())
    })
}

/// `sys.indexes.type` values for clustered (5) and nonclustered (6) columnstore indexes.
pub const fn is_columnstore_index_type(index_type: u8) -> bool {
    matches!(index_type, 5 | 6)
}

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.columnstore_rowgroups.title"));

pub const SOURCE: &str = crate::read_sources::catalog::COLUMNSTORE_ROWGROUPS.id;
pub const MAX_ROWS: u32 = 128;
pub const SCAN: ScanPolicy = ScanPolicy::Never;

pub const fn available(version: SqlServerVersion, route: ReadRoute) -> bool {
    SCAN.allows(route)
        && version.supports_catalog()
        && version.engine_edition().supports_current_type_schema(Some(version.major.get()))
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

pub use culprit_mssql_portable::reports::columnstore::MssqlColumnstoreTarget;
pub trait ColumnstoreSelection: Sized {
    fn is_valid(&self) -> bool;
    fn key(&self) -> Result<String>;
}

impl ColumnstoreSelection for MssqlColumnstoreTarget {
    fn is_valid(&self) -> bool {
        self.table.is_valid()
            && self.table.database_id <= i32::MAX as u32
            && self.table.object_id <= i32::MAX as u32
            && (1..=i32::MAX as u32).contains(&self.index_id)
            && native_clock(&self.table_modified_without_offset)
            && self.partition_number.is_none_or(|partition| (1..=i32::MAX as u32).contains(&partition))
    }
    fn key(&self) -> Result<String> {
        if !self.is_valid() {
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
        rowgroup_owner_is_qualified(&self.context)
            && self.target.is_valid()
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
    pub fn fits_original(&self, context: &NativeReadContext, target: &MssqlColumnstoreTarget, index_type: u8) -> bool {
        &self.context == context && &self.target == target && self.index_type == index_type && self.is_valid()
    }
}

pub fn rowgroup_owner_is_qualified(context: &NativeReadContext) -> bool {
    context.has_qualified_local_owner()
        && context.target.database().is_some()
        && context.target.engine() == ID
        && context.database_writable.is_some()
        && matches!(&context.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
            if matches!(member.kind, SharedResourceKind::Instance | SharedResourceKind::Node))
}
pub fn valid_coverage(coverage: &StateSourceCoverage, records: u32) -> bool {
    records <= MAX_ROWS && coverage.source == SOURCE && coverage.records == records && coverage.is_valid()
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

impl ColumnstoreRowgroup {
    fn valid_for(&self, target: &MssqlColumnstoreTarget, index_type: u8) -> bool {
        self.valid_selection(&target.table, target.index_id, target.partition_number, index_type)
    }

    fn valid_selection(
        &self,
        table: &MssqlObjectIdentity,
        index_id: u32,
        partition: Option<u32>,
        index_type: u8,
    ) -> bool {
        self.database_id == table.database_id
            && self.object_id == table.object_id
            && self.index_id == index_id
            && native_id(self.partition_number)
            && partition.is_none_or(|partition| partition == self.partition_number)
            && self.row_group_id <= i32::MAX as u32
            && matches!(self.index_type, 5 | 6)
            && self.index_type == index_type
            && self.state <= 4
            && [self.delta_store_hobt_id, self.total_rows, self.deleted_rows, self.size_bytes]
                .into_iter()
                .flatten()
                .all(|count| count.get() <= i64::MAX as u64)
            && self.total_rows.zip(self.deleted_rows).is_none_or(|(total, deleted)| deleted <= total)
    }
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

    pub fn original_row(
        &self,
        row: ColumnstoreRowgroup,
        target: &MssqlColumnstoreTarget,
    ) -> Result<MssqlColumnstoreRowgroup> {
        if self.target.target != decode::with_schema(target, self.target.target.schema.clone())? {
            return changed();
        }
        let end = UtcInstant::parse(&self.owner.observed_until)?;
        if !self.matches_row(&row) || !within(&row.observed_at, &self.target.observed_at, &end) {
            return invalid();
        }
        Ok(MssqlColumnstoreRowgroup {
            context: self.owner.clone(),
            target: target.clone(),
            observed_at: row.observed_at.into(),
            partition_number: row.partition_number,
            row_group_id: row.row_group_id,
            index_type: row.index_type,
            delta_store_hobt_id: row.delta_store_hobt_id.map(String::from),
            state: row.state,
            total_rows: row.total_rows,
            deleted_rows: row.deleted_rows,
            size_bytes: row.size_bytes,
        })
    }

    fn matches_row(&self, row: &ColumnstoreRowgroup) -> bool {
        let target = &self.target.target;
        row.valid_selection(&target.table, target.index_id, target.partition_number, self.target.index_type)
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

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub fn point_fits_source(point: &MssqlColumnstoreRowgroup, source: &impl OwnSource) -> bool {
    matches!(selected_read(source), Ok(SelectedRead::ColumnstoreRowgroups(read)) if read.contains(point))
}

/// Where and when a capture read the row groups.
pub fn recorded_context(source: &impl OwnSource) -> Result<NativeReadContext> {
    let SelectedRead::ColumnstoreRowgroups(read) = selected_read(source)? else {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    };
    Ok(read.into_context())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod read_tests;
