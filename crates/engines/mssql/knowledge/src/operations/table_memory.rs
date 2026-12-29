//! One selected native table's current XTP allocations. These are not row counts or pressure evidence.
use crate::{
    catalog::reads::table_memory::TableMemory,
    facts::snapshot::{FactIn, OwnSource},
    reads::{ReadRow, Shared, Target, Texts, lent, original},
};
use culprit_model::Counter;
use culprit_model::{
    ErrorCode, MeasurementScope, Result, SourceFailure, StateSourceCoverage, locate_error, time::ObservationBounds,
};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{CollectionStop, NativeReadContext, own_rows::HostRow, saved_report::OwnRead};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod report;
pub use report::{TableMemoryOrigin, TableMemoryReport, unavailable};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.table_memory.title"));

pub const MSSQL_TABLE_MEMORY_SOURCE: &str = crate::read_sources::resources::TABLE_MEMORY.id;

pub use culprit_mssql_portable::reports::table_memory::MssqlTableMemoryMetadata;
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
        self.table.can_be_asked()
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
}

impl ReadRow for MssqlTableMemory {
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

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

/// Where and when a capture read the memory of its table.
pub fn recorded_context(source: &impl OwnSource) -> Result<NativeReadContext> {
    original::<TableMemory, _>(source).map(|read| read.into_parts().0)
}

pub fn point_fits_source(point: &MssqlTableMemory, source: &impl OwnSource) -> bool {
    original::<TableMemory, _>(source).is_ok_and(|read| read.contains(point))
}

pub fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<TableMemoryReport> {
    lent::<TableMemory, Row, _>(read, |original, points| match points.as_slice() {
        [] => report::explain(original, None, read.is_complete()),
        [point] => report::explain(original, Some(point), read.is_complete()),
        _ => Err(locate_error!(invalid())),
    })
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
        assert!(valid.can_be_asked());
        let overflow_db = MssqlObjectIdentity { database_id: i32::MAX as u32 + 1, ..valid.clone() };
        assert!(!overflow_db.can_be_asked());
        let overflow_obj = MssqlObjectIdentity { object_id: i32::MAX as u32 + 1, ..valid };
        assert!(!overflow_obj.can_be_asked());
    }
}
