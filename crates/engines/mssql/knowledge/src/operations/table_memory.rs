//! One selected native table's current XTP allocations. These are not row counts or pressure evidence.
use crate::facts::{
    MssqlFact,
    selected::{SelectedRead, selected_read},
    snapshot::{OwnSource, SnapshotSample},
};
use culprit_model::Counter;
use culprit_model::{
    ErrorCode, Result, SourceFailure, SourceState, StateSourceCoverage, locate_error, time::ObservationBounds,
};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{CollectionStop, NativeReadContext, captured_snapshot::CapturedSnapshotRead};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod report;
pub use report::{TableMemoryOrigin, TableMemoryRead, TableMemoryReport, unavailable};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.table_memory.title"));

pub const MSSQL_TABLE_MEMORY_SOURCE: &str = crate::read_sources::resources::TABLE_MEMORY.id;

/// SQL Server `database_id` and `object_id` catalog keys are signed 32-bit `INT` values.
pub fn is_valid_target(target: &MssqlObjectIdentity) -> bool {
    target.is_valid() && target.database_id <= i32::MAX as u32 && target.object_id <= i32::MAX as u32
}

pub use culprit_mssql_portable::reports::table_memory::MssqlTableMemoryMetadata;
pub struct TableMemoryFrame {
    pub origin: TableMemoryOrigin,
    pub point: Option<MssqlTableMemory>,
}

pub trait TableMemoryCoverage: Sized {
    fn coverage(&self, records: u32) -> StateSourceCoverage;
    fn is_valid(&self) -> bool;
    fn available(&self) -> bool;
}

impl TableMemoryCoverage for MssqlTableMemoryMetadata {
    fn coverage(&self, records: u32) -> StateSourceCoverage {
        if self.available() {
            return StateSourceCoverage::collected(MSSQL_TABLE_MEMORY_SOURCE.into(), records);
        }
        if self.memory_optimized == Some(false) {
            return StateSourceCoverage::not_applicable(MSSQL_TABLE_MEMORY_SOURCE.into());
        }
        let failure = if self.dmv_permission == Some(false) {
            SourceFailure::missing(crate::rights::STATE)
        } else if self.metadata_visible == Some(false) {
            SourceFailure::missing(crate::rights::DEFINITION)
        } else if self.xtp_supported == Some(false) || !self.layout_available {
            ErrorCode::Unsupported.into()
        } else {
            ErrorCode::QueryFailed.into()
        };
        StateSourceCoverage::unavailable(MSSQL_TABLE_MEMORY_SOURCE.into(), failure, None)
    }

    fn is_valid(&self) -> bool {
        ObservationBounds::new(&self.observed_at, &self.observed_at).is_some()
            && self.observed_at.len() <= 64
            && [&self.schema, &self.name].into_iter().all(|name| !name.is_empty() && name.len() <= 2048)
    }
    fn available(&self) -> bool {
        self.memory_optimized == Some(true)
            && self.xtp_supported == Some(true)
            && self.dmv_permission == Some(true)
            && self.metadata_visible == Some(true)
            && self.layout_available
    }
}

/// KiB quantities remain exact, independent nullable native bigint gauges; table-used includes row versions.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID, validate = Self::validate_admission)]
pub struct MssqlTableMemory {
    pub table: MssqlObjectIdentity,
    pub observed_at: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub allocated_table_kibibytes: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub used_table_kibibytes: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub allocated_indexes_kibibytes: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub used_indexes_kibibytes: Option<Counter>,
}
impl MssqlTableMemory {
    fn validate_admission(
        &self,
        visitor: &mut culprit_model::engine_owners::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::engine_owners::OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    pub fn is_valid(&self) -> bool {
        is_valid_target(&self.table)
            && self.observed_at.len() <= 64
            && ObservationBounds::new(&self.observed_at, &self.observed_at).is_some()
            && [
                self.allocated_table_kibibytes,
                self.used_table_kibibytes,
                self.allocated_indexes_kibibytes,
                self.used_indexes_kibibytes,
            ]
            .into_iter()
            .all(crate::row::fits_bigint)
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.table.key()
    }
    pub fn qualifies_capture(
        context: &NativeReadContext,
        target: &MssqlObjectIdentity,
        metadata: &MssqlTableMemoryMetadata,
        coverage: &StateSourceCoverage,
        records: u32,
    ) -> bool {
        target.is_valid()
            && metadata.is_valid()
            && target.database_id <= i32::MAX as u32
            && target.object_id <= i32::MAX as u32
            && super::qualified_local_database(context)
            && records <= 1
            && coverage.source == MSSQL_TABLE_MEMORY_SOURCE
            && coverage.records == records
            && ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(&metadata.observed_at))
            && (coverage.state != SourceState::NotApplicable || metadata.memory_optimized == Some(false))
            && (records == 0 && !matches!(coverage.state, SourceState::Collected | SourceState::Empty)
                || metadata.available())
    }

    pub fn fits_original(
        &self,
        context: &NativeReadContext,
        target: &MssqlObjectIdentity,
        metadata: &MssqlTableMemoryMetadata,
    ) -> bool {
        self.is_valid()
            && &self.table == target
            && metadata.available()
            && ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
            && self.observed_at == metadata.observed_at
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

/// Where and when a capture read the memory of its table.
pub fn recorded_context(source: &impl OwnSource) -> Result<NativeReadContext> {
    original(source).map(TableMemoryRead::into_context)
}

fn original(source: &impl OwnSource) -> Result<TableMemoryRead<'_>> {
    let SelectedRead::TableMemory(read) = selected_read(source)? else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    Ok(read)
}

pub fn point_fits_source(point: &MssqlTableMemory, source: &impl OwnSource) -> bool {
    original(source).is_ok_and(|read| read.contains(point))
}

pub fn explain_capture<Source: OwnSource>(
    read: &CapturedSnapshotRead<Source, Source::Row>,
) -> Result<TableMemoryReport> {
    if !read.is_valid() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let rows: Vec<_> = read.observations.iter().collect();
    explain_rows(&read.description, &rows, read.read_complete)
}

pub fn explain_rows<Source: OwnSource>(
    source: &Source,
    rows: &[&Source::Row],
    read_complete: bool,
) -> Result<TableMemoryReport> {
    let read = original(source)?;
    let point = match rows {
        [] => None,
        [row] if SnapshotSample::is_valid(*row) => match row.native_fact() {
            Some(MssqlFact::MssqlTableMemory(point)) => Some(point.as_ref()),
            _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
        },
        _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
    };
    read.explain(point, read_complete)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_memory_target_enforces_sql_server_int_bounds() {
        let valid = MssqlObjectIdentity {
            database_id: 5,
            object_id: i32::MAX as u32,
            created_without_offset: "2026-01-01T00:00:00".into(),
        };
        assert!(is_valid_target(&valid));
        let overflow_db = MssqlObjectIdentity { database_id: i32::MAX as u32 + 1, ..valid.clone() };
        assert!(!is_valid_target(&overflow_db));
        let overflow_obj = MssqlObjectIdentity { object_id: i32::MAX as u32 + 1, ..valid };
        assert!(!is_valid_target(&overflow_obj));
    }
}
