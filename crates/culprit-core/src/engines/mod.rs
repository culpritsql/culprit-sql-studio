//! Portable policy facade and source-owned native evidence.

#[cfg(feature = "telemetry")]
use crate::{key, t};
pub use culprit_model::{ReplicaLagKind, SequenceAllocationAdvice};

pub(crate) mod clickhouse;
#[cfg(feature = "telemetry")]
mod existing_index;
#[cfg(feature = "telemetry")]
pub use existing_index::{ExistingIndexAdvice, ExistingIndexChange};
mod inputs;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod lookup_observer;
pub(crate) mod mssql;
pub(crate) mod mysql;
mod native;
pub(crate) mod postgres;
#[cfg(all(test, feature = "telemetry"))]
mod product_tests;
#[cfg(test)]
mod roster_tests;
pub(crate) mod sqlite;
#[cfg(all(test, feature = "telemetry"))]
mod tests;
#[cfg(test)]
mod value_admission_tests;
pub(crate) mod yugabyte;

#[cfg(feature = "telemetry")]
pub(crate) use culprit_model::IndexVisibility;
#[cfg(feature = "telemetry")]
pub use culprit_model::WaitPolicyPeriod;
pub use culprit_model::{Ability, Dialect, EngineAbilities, GrammarProfile, ServerInfo, SessionAction, wire_name};
pub use culprit_model::{
    CheckSupport, CleanupEvidence, Connect, ConnectionChurnDetail, ConnectionChurnFix, ConnectionChurnSpec,
    ConstraintValidation, CounterResetBasis, CoverageInput, DatabaseProduct, DateCastIndexUse, Engine, EngineFacts,
    EngineId, EngineRefusal, EvidencePresentation, HistogramStrategy, IndexWriteAccounting, LockCapture, LockHistory,
    OnlineIndexDdlKind, ParallelCatalogSettings, ParallelWorkerRows, ParallelWorkerUnit, PartitionTail,
    PlanCatalogNumbers, PlanCostInput, PlanCoverageWording, PlanFlavorLabel, PlanPolicy, PlanningStep,
    ProductDescriptor, ProductFacts, Profile, QueryFamilyGrouping, ReadUnit, ReferencedKeyLockKind, Refusal,
    ResolveResult, ResolvedEngine, ResolvedServer, Roster, RosterBuildError, ServerPolicyInput, SessionIdFormat,
    SettingChange, SqlSyntax, StatementMetrics, StatisticsFreshness, StorageFileGrouping, StorageWaitComparison,
    UnstableQueryGuidance, UuidStorage, ValueAdmissionError, WaitSampling, WriteLog, WriteRows,
};
#[cfg(all(test, feature = "telemetry"))]
pub(crate) use culprit_mssql_portable::mssql_statement_keywords;
pub use culprit_postgres_portable::TIMESCALE_FRESHNESS_OPTION;
pub use inputs::{EngineAccess, PlanView, ResolvedConnection};
#[cfg(feature = "telemetry")]
pub use inputs::{ResolvedReport, ResolvedSnapshot};
pub use mssql::QueryStoreReadMode;
#[cfg(feature = "telemetry")]
pub use mssql::integrity_check_age_days as mssql_integrity_check_age_days;
#[cfg(feature = "telemetry")]
pub use mysql::{
    activity_statement_identity as mysql_activity_statement_identity, wait_category as mysql_wait_category,
};
#[cfg(feature = "telemetry")]
pub(crate) use native::native_spec_for_id;
#[cfg(feature = "telemetry")]
pub use native::recorded_capability_label;
#[cfg(feature = "telemetry")]
pub(crate) use native::retained_settings_product_id;
pub use native::{NativeEngineSpec, native_spec};
#[cfg(feature = "telemetry")]
pub use postgres::activity_statement_identity as postgres_activity_statement_identity;
pub use yugabyte::node_member as ysql_node_member;
pub use yugabyte::session_target as ysql_session_target;

pub mod ids {
    pub use culprit_clickhouse_portable::ID as CLICKHOUSE;
    pub use culprit_mssql_portable::ID as MSSQL;
    pub use culprit_mysql_portable::ID as MYSQL;
    pub use culprit_postgres_portable::ID as POSTGRES;
    pub use culprit_sqlite_portable::ID as SQLITE;
    pub use culprit_yugabyte_portable::ID as YUGABYTE;
}

pub(crate) mod admission_ids {
    #[cfg(feature = "telemetry")]
    pub(crate) use super::ids::CLICKHOUSE;
    pub(crate) use super::ids::{MSSQL, MYSQL, POSTGRES, YUGABYTE};

    pub(crate) fn pg_format_owner(owner: &crate::EngineId) -> bool {
        *owner == POSTGRES || *owner == YUGABYTE
    }

    pub(crate) fn mssql_owner(owner: &crate::EngineId) -> bool {
        *owner == MSSQL
    }
}

/// The owner's portable profile for code that is already inside a native boundary.
pub(crate) mod native_policy {
    pub(crate) fn mssql() -> &'static super::Profile {
        &culprit_mssql_portable::PROFILE
    }
    pub(crate) fn postgres() -> &'static super::Profile {
        &culprit_postgres_portable::PROFILE
    }
    pub(crate) fn mysql() -> &'static super::Profile {
        &culprit_mysql_portable::PROFILE
    }
    #[cfg(feature = "telemetry")]
    pub(crate) fn clickhouse() -> &'static super::Profile {
        &culprit_clickhouse_portable::PROFILE
    }
}

pub(crate) use culprit_mssql_portable::filter_grammar as native_filter_grammar;

pub fn mssql_statistics_target(sql: &str) -> Option<String> {
    let readings =
        crate::sql::readings_for_grammar(crate::sql::without_parameter_list(sql), native_filter_grammar()).ok()?;
    culprit_mssql_portable::mssql_statistics_target_for_readings(&readings)
}

/// Read-only catalog SQL in the engine's dialect. Column rows are schema, table, table kind, column and native type.
#[derive(Clone, Copy)]
pub struct EditorCatalogQueries {
    pub columns: &'static str,
    pub databases: &'static str,
    /// Some table types can only be inspected individually, for example SQLite virtual tables.
    pub supplemental: Option<SupplementalCatalogQueries>,
}

#[derive(Clone, Copy)]
pub struct SupplementalCatalogQueries {
    pub list_tables: &'static str,
    pub columns_for: fn(&str) -> String,
}

#[cfg(feature = "telemetry")]
pub enum MissingWaitEvidence {
    SampledSessions,
    InstrumentedWaits,
    WaitCounters,
    Unavailable { explanation: &'static str, source: Option<&'static str> },
}

/// Source of the dashboard's health and replication evidence. Lag counters also describe what an empty set proves.
#[cfg(feature = "telemetry")]
pub enum OperationalDashboard {
    ReplicaLag { empty_status: crate::TileStatus, empty_message: &'static str },
    ClickHouseSystemTables,
}
