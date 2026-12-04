//! Everything Culprit knows about each engine, one file per engine: its name, what it can answer, how it spells the SQL
//! Culprit suggests ([`Dialect`]), and how it says what every check needs to say about it (applying a setting,
//! refreshing statistics, what its statement statistics don't record). Checks ask the engine's [`Profile`] instead of
//! matching the engine. A new engine adds a file here and an entry in the built-in profile table and an arm in [`native_spec`].
//! Advice a single check gives for one engine (how to fix a spill on PostgreSQL) stays with that check.
//!
//! Its words are messages in the language catalogs (`core.engines.*`): what Rust asks for is said in the current
//! language, and what the app reads (`app/src/gen/engines.json`, [`EngineFacts`]) are message keys, with ids its messages
//! `select` on where another language's words agree with the engine's (its log, its planning step).

mod clickhouse;
#[cfg(feature = "telemetry")]
mod existing_index;
#[cfg(feature = "telemetry")]
pub use existing_index::{ExistingIndexAdvice, ExistingIndexChange};
mod inputs;
mod legacy_facts;
mod live_values;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod lookup_observer;
mod mssql;
mod mysql;
mod native;
pub use native::{NativeEngineSpec, native_spec};
pub(crate) mod pg_identifiers;
mod policy_values;
mod postgres;
mod presentation;
mod products;
pub(crate) mod profile;
mod roster;
mod sqlite;
mod statement_metrics;
#[cfg(all(test, feature = "telemetry"))]
mod tests;
mod timescale;
mod yugabyte;

/// Named profiles for native code that already owns its dialect.
pub(crate) mod native_policy {
    pub(crate) fn mssql() -> &'static super::Profile {
        &super::mssql::portable::PROFILE
    }

    #[cfg(feature = "telemetry")]
    pub(crate) fn postgres() -> &'static super::Profile {
        &super::postgres::portable::PROFILE
    }

    #[cfg(feature = "telemetry")]
    pub(crate) fn mysql() -> &'static super::Profile {
        &super::mysql::portable::PROFILE
    }

    #[cfg(feature = "telemetry")]
    pub(crate) fn clickhouse() -> &'static super::Profile {
        &super::clickhouse::portable::PROFILE
    }
}

/// Stable ids used to classify owner-bearing saved variants. These aliases expose identity only.
pub(crate) mod admission_ids {
    #[cfg(feature = "telemetry")]
    pub(crate) use crate::Engine::Clickhouse as CLICKHOUSE;
    pub(crate) use crate::Engine::{
        Mssql as MSSQL, Mysql as MYSQL, Postgres as POSTGRES, Sqlite as SQLITE, Yugabyte as YUGABYTE,
    };

    pub(crate) fn pg_format_owner(owner: &crate::EngineId) -> bool {
        matches!(*owner, POSTGRES | YUGABYTE)
    }

    pub(crate) fn mssql_owner(owner: &crate::EngineId) -> bool {
        *owner == MSSQL
    }
}

pub use crate::dialect::grammar::SqlSyntax;
pub use inputs::{EngineAccess, PlanPolicy, PlanView, ResolvedConnection, ResolvedServer};
#[cfg(feature = "telemetry")]
pub use inputs::{ResolvedReport, ResolvedSnapshot};
pub use live_values::{SessionIdFormat, WaitSampling};
pub use mssql::QueryStoreReadMode;
#[cfg(feature = "telemetry")]
pub use mssql::integrity_check_age_days as mssql_integrity_check_age_days;
#[cfg(feature = "telemetry")]
pub use mysql::{
    activity_statement_identity as mysql_activity_statement_identity, wait_category as mysql_wait_category,
};
#[cfg(feature = "telemetry")]
pub(crate) use native::retained_settings_product_id;
pub use policy_values::{
    CheckSupport, CleanupEvidence, ConnectionChurnDetail, ConnectionChurnFix, ConnectionChurnSpec,
    ConstraintValidation, CounterResetBasis, IndexWriteAccounting, LockCapture, LockHistory, OnlineIndexDdlKind,
    PartitionTail, QueryFamilyGrouping, ReferencedKeyLockKind, ReplicaLagKind, SequenceAllocationAdvice, SettingChange,
    StorageFileGrouping, StorageWaitComparison, UnstableQueryGuidance, UuidStorage,
};
#[cfg(feature = "telemetry")]
pub use postgres::activity_statement_identity as postgres_activity_statement_identity;
pub use postgres::portable::TIMESCALE_FRESHNESS_OPTION;
pub(crate) use presentation::TextSpec;
pub use presentation::{Connect, EvidencePresentation, Refusal, StatisticsFreshness};
pub(crate) use products::IndexVisibility;
pub use products::{DatabaseProduct, ProductFacts};
pub use products::{HistogramStrategy, ProductDescriptor};
#[cfg(feature = "telemetry")]
pub use profile::WaitPolicyPeriod;
#[cfg(feature = "telemetry")]
pub(crate) use profile::wait_per_unit;
pub use profile::{
    CoverageInput, DateCastIndexUse, ParallelCatalogSettings, ParallelWorkerRows, ParallelWorkerUnit,
    PlanCatalogNumbers, PlanCostInput, PlanCoverageWording, PlanFlavorLabel, Profile, ServerPolicyInput,
};
pub use roster::{
    EngineRefusal, ResolveResult, ResolvedEngine, Roster, RosterBuildError, ValueAdmissionError, builtin_roster,
};
pub use statement_metrics::{PlanningStep, ReadUnit, StatementMetrics, WriteLog, WriteRows};
pub use yugabyte::node_member as ysql_node_member;
pub use yugabyte::session_target as ysql_session_target;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::dialect::{CompilationDirective, Dialect, GrammarProfile, ReadSafetyProfile};
use crate::error::{Error, ErrorCode};
use crate::i18n::{self, Arg};
#[cfg(feature = "telemetry")]
use crate::key;
#[cfg(feature = "telemetry")]
use crate::model::ServerInfo;
use crate::model::{Ability, Engine, EngineAbilities, EngineId, SessionAction, wire_name};
use crate::t;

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

/// Everything the app needs to know about an engine without a connection: written to `app/src/gen/engines.json`.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct EngineFacts {
    pub default_port: Option<u16>,
    pub page_size_kb: Option<u32>,
    pub evidence_presentation: EvidencePresentation,
    pub partition_tail: PartitionTail,
    pub label: String,
    pub products: Vec<ProductFacts>,
    pub abilities: EngineAbilities,
    pub session_actions: Vec<SessionAction>,
    pub session_id_format: SessionIdFormat,
    pub waiting_state: String,
    pub connect: Connect,
    /// Message keys: what a scan of it can't establish.
    pub limitations: Vec<String>,
    /// The reason for every ability it lacks, by ability.
    pub refusals: BTreeMap<String, Refusal>,
    pub sql_syntax: SqlSyntax,
    pub statement_metrics: StatementMetrics,
    pub constraint_validation: ConstraintValidation,
    pub cleanup_evidence: CleanupEvidence,
    pub integrity_history_note: Option<String>,
    pub wait_sampling: Option<WaitSampling>,
    pub connection_security: Option<crate::ConnectionSecuritySpec>,
    pub native_plan_extension: Option<String>,
    pub native_plan_save_label: String,
    pub native_plan_save_hint: String,
    pub at_prefixed_compiled_parameters: bool,
    pub primary_key_size_note: Option<String>,
    pub distributed_query_workers: bool,
}

impl Engine {
    /// Engines whose [`CheckSupport`] satisfies `predicate`, in canonical [`Engine::ALL`] order.
    pub fn engines_where(predicate: impl Fn(CheckSupport) -> bool) -> Vec<Engine> {
        Engine::ALL.into_iter().filter(|e| predicate(e.spec().check_support())).collect()
    }

    /// Resolve only the configured/default route. This never establishes a native database incarnation.
    pub fn network_port(self, explicit: Option<u16>) -> crate::Result<u16> {
        explicit
            .or_else(|| self.spec().default_port())
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("core.connection.network_port_unavailable")))
    }

    /// Everything Culprit knows about this engine.
    pub fn spec(self) -> &'static Profile {
        #[cfg(any(test, feature = "test-support"))]
        lookup_observer::profile();
        builtin_profile(self)
    }

    pub fn label(self) -> &'static str {
        self.spec().label()
    }

    pub fn grammar(self) -> &'static GrammarProfile {
        self.spec().grammar()
    }

    pub(crate) fn read_safety(self) -> &'static ReadSafetyProfile {
        self.spec().read_safety()
    }

    pub fn compilation_recheck_directive(self) -> Option<&'static CompilationDirective> {
        self.spec().compilation_recheck_directive()
    }

    pub fn character_types_share_fk_text_family(self) -> bool {
        self.spec().character_types_share_fk_text_family()
    }

    pub fn explain_aggregate_run_variation(self) -> bool {
        self.spec().explain_aggregate_run_variation()
    }

    pub fn retains_statement_family_entries(self) -> bool {
        self.spec().retains_statement_family_entries()
    }

    pub fn unqualified_monitoring_relations(self) -> &'static [&'static str] {
        self.spec().unqualified_monitoring_relations()
    }

    pub fn nested_loop_conditions_support_cross_join_inference(self) -> bool {
        self.spec().nested_loop_conditions_support_cross_join_inference()
    }

    pub(crate) fn redact_database_qualifiers(self) -> bool {
        self.spec().redact_database_qualifiers()
    }

    pub(crate) fn preserve_subplan_references(self) -> bool {
        self.spec().preserve_subplan_references()
    }

    pub(crate) fn redact_function_to_two_parts(self) -> bool {
        self.spec().redact_function_to_two_parts()
    }

    pub(crate) fn redact_parameter_type_schema(self) -> bool {
        self.spec().redact_parameter_type_schema()
    }

    pub(crate) fn redact_xml_plan(self) -> bool {
        self.spec().redact_xml_plan()
    }

    /// What the engine can answer, defined in its own file: the CLI, the MCP server and the app offer only these, and
    /// the app reads this same table (`app/src/gen/abilities.json`, written by this crate's tests).
    pub fn abilities(self) -> EngineAbilities {
        self.spec().abilities()
    }

    /// How this engine spells the SQL Culprit suggests.
    pub fn dialect(self) -> &'static dyn Dialect {
        self.spec().dialect()
    }

    /// The error a surface returns when asked for something the engine can't do, in the current language.
    pub fn refused(self, ability: Ability) -> Error {
        refusal_error(self.spec(), ability)
    }

    /// What the app reads about this engine (see [`EngineFacts`]).
    pub fn facts(self) -> EngineFacts {
        builtin_engine_facts(self)
    }
}

fn builtin_engine_facts(id: EngineId) -> EngineFacts {
    builtin_roster().require(&id).expect("the built-in roster admits every saved engine").facts()
}

impl ResolvedEngine {
    /// The app's engine facts derived from this admitted engine.
    pub fn facts(self) -> EngineFacts {
        build_engine_facts(self.spec())
    }
}

fn build_engine_facts(spec: &Profile) -> EngineFacts {
    let abilities = spec.abilities();
    EngineFacts {
        default_port: spec.default_port(),
        page_size_kb: spec.page_size_kb(),
        evidence_presentation: spec.evidence_presentation(),
        connection_security: spec.connection_security(),
        partition_tail: spec.partition_tail(),
        products: spec.products().iter().map(legacy_facts::product_facts).collect(),
        statement_metrics: spec.statement_metrics(),
        constraint_validation: spec.constraint_validation(),
        cleanup_evidence: spec.cleanup_evidence(),
        integrity_history_note: spec.integrity_history_note().map(str::to_owned),
        wait_sampling: spec.wait_sampling(),
        sql_syntax: SqlSyntax::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(
            spec.wire_sql_syntax,
        ))
        .expect("a built-in profile declares a known legacy browser wire tag"),
        label: spec.label().into(),
        abilities,
        session_actions: spec.session_actions(),
        session_id_format: spec.session_id_format(),
        waiting_state: spec.waiting_state().into(),
        connect: spec.connect(),
        limitations: spec.limitation_keys().iter().map(|key| key.to_string()).collect(),
        refusals: Ability::ALL
            .into_iter()
            .filter(|a| !abilities.has(*a))
            .map(|a| (wire_name(&a), spec.refusal(a)))
            .collect(),
        native_plan_extension: spec.native_plan_extension().map(str::to_owned),
        native_plan_save_label: spec.native_plan_save_label().to_owned(),
        native_plan_save_hint: spec.native_plan_save_hint().to_owned(),
        at_prefixed_compiled_parameters: spec.at_prefixed_compiled_parameters(),
        primary_key_size_note: spec.primary_key_size_note().map(str::to_owned),
        distributed_query_workers: spec.distributed_query_workers(),
    }
}

fn refusal_error(profile: &Profile, ability: Ability) -> Error {
    let r = profile.refusal(ability);
    let id = wire_name(&ability);
    let args = [("engine", Arg::from(profile.label())), ("ability", Arg::from(id.as_str()))];
    let error = Error::new(ErrorCode::Unsupported, i18n::t(i18n::borrow_catalog_key(&r.message), &args));
    match r.hint {
        Some(hint) => error.with_hint(i18n::t(i18n::borrow_catalog_key(&hint), &args)),
        None => error,
    }
}

fn builtin_profile(id: EngineId) -> &'static Profile {
    match id {
        Engine::Mssql => &mssql::portable::PROFILE,
        Engine::Postgres => &postgres::portable::PROFILE,
        Engine::Yugabyte => &yugabyte::portable::PROFILE,
        Engine::Mysql => &mysql::portable::PROFILE,
        Engine::Sqlite => &sqlite::portable::PROFILE,
        Engine::Clickhouse => &clickhouse::portable::PROFILE,
    }
}

pub(crate) fn native_filter_grammar() -> &'static GrammarProfile {
    &mssql::portable::GRAMMAR
}

#[cfg(all(test, feature = "telemetry"))]
pub(crate) use mssql::portable::mssql_statement_keywords;
pub use mssql::portable::mssql_statistics_target;
