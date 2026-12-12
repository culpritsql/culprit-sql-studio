//! Portable policy facade and source-owned native evidence.

use crate::{key, t};
use culprit_model::{ReplicaLagKind, SequenceAllocationAdvice};

pub(crate) mod clickhouse;
pub(crate) use clickhouse::{CLICKHOUSE_OPERATIONAL_READ, COLUMNAR_HEALTH_CHECK};
mod existing_index;
pub use existing_index::{ExistingIndexAdvice, ExistingIndexChange};
mod inputs;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod lookup_observer;
pub(crate) mod mssql;
pub(crate) mod mysql;
mod native;
pub(crate) mod postgres;
#[cfg(test)]
mod product_tests;
#[cfg(test)]
mod roster_tests;
pub(crate) mod sqlite;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod value_admission_tests;
pub(crate) mod yugabyte;

#[cfg(test)]
use culprit_model::IndexVisibility;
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
#[cfg(test)]
pub(crate) use culprit_mssql_portable::mssql_statement_keywords;
pub use culprit_mysql_knowledge::activity::wait_category as mysql_wait_category;
pub use culprit_postgres_portable::TIMESCALE_FRESHNESS_OPTION;
pub use inputs::{EngineAccess, PlanView, ResolvedConnection};
pub use inputs::{ResolvedReport, ResolvedSnapshot};
// Host fixture composition uses the owner’s production statement identity.
pub use culprit_mysql_knowledge::activity::activity_statement_identity as mysql_activity_statement_identity;
pub(crate) use native::native_spec_for_id;
pub use native::recorded_capability_label;
pub(crate) use native::retained_settings_product_id;
pub use native::{NativeEngineSpec, native_spec};

/// Resolve the closed static [`culprit_model::AdviceFragmentSet`] for `engine_tag` during deserialization.
///
/// Honors any explicit roster scope installed via [`culprit_model::with_roster_advice_fragments`]
/// first; otherwise resolves built-in engine fragment tables directly from the portable roster.
pub fn advice_fragments_for_read(engine_tag: &str) -> Option<culprit_model::AdviceFragmentSet> {
    culprit_model::resolve_read_advice_fragments(engine_tag, |tag| {
        culprit_portable_roster::profile_for_tag(tag).map(|profile| profile.dialect().advice_fragments())
    })
}

static BUILTIN_ANALYSIS_POLICIES: std::sync::OnceLock<culprit_check_kit::engine_policy::AnalysisPolicies> =
    std::sync::OnceLock::new();

/// Open registry of built-in engine plan-analysis and brief policies. Callers with out-of-tree engines
/// can extend this set with [`culprit_check_kit::engine_policy::AnalysisPolicies::with_entry`] or build their own.
pub fn builtin_analysis_policies() -> &'static culprit_check_kit::engine_policy::AnalysisPolicies {
    BUILTIN_ANALYSIS_POLICIES.get_or_init(|| {
        culprit_check_kit::engine_policy::AnalysisPolicies::new([
            &mssql::ANALYSIS_POLICY as &'static dyn culprit_check_kit::engine_policy::EngineAnalysisPolicyProvider,
            &postgres::ANALYSIS_POLICY,
            &yugabyte::ANALYSIS_POLICY,
            &mysql::ANALYSIS_POLICY,
            &sqlite::ANALYSIS_POLICY,
            &clickhouse::ANALYSIS_POLICY,
        ])
        .expect("built-in engine analysis policies must have unique ids")
    })
}
pub use culprit_postgres_knowledge::family::activity::statement_identity as postgres_activity_statement_identity;
pub use culprit_yugabyte_knowledge::statements::node_member as ysql_node_member;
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
    pub(crate) use super::ids::CLICKHOUSE;
    pub(crate) use super::ids::{MSSQL, MYSQL, POSTGRES, YUGABYTE};

    pub(crate) fn pg_format_owner(owner: &crate::EngineId) -> bool {
        *owner == POSTGRES || *owner == YUGABYTE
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

pub enum MissingWaitEvidence {
    SampledSessions,
    InstrumentedWaits,
    WaitCounters,
    Unavailable { explanation: &'static str, source: Option<&'static str> },
}

/// Source of the dashboard's health and replication evidence. Lag counters also describe what an empty set proves.
pub enum OperationalDashboard {
    ReplicaLag { empty_status: crate::TileStatus, empty_message: &'static str },
}
