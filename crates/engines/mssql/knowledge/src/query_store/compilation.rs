//! Native query incarnation and compilation counters are scoped to one original logical database.
use crate::query_store::identity::{
    query_store_owner, query_store_query_identity_is_complete, query_store_query_incarnation_key,
};
use crate::row::{NativeRow, RowError, optional_count, optional_nonnegative_number};
use culprit_check_kit::compiling::{AskedEachRun, CompileMemoryWords, CompilingWords};
use culprit_model::{
    Counter, Result, catalog_key,
    identity::NativeQueryIdentity,
    plan::DefinitionPayload,
    time::{canonical_time, valid_reset},
    workload::StatementOrigin,
};
use culprit_protocol::{CollectionStop, NativeReadContext, QueryIdGeneration, QueryIdOwner};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
pub mod baseline;
pub mod capture;
mod history;
pub use history::{Compilation, CompileHistory};
mod timings;
pub use timings::{MssqlCompilationStage, MssqlCompilationTimings};
pub mod report;
pub(crate) mod saved;
pub mod view;

pub const WORDS: CompilingWords = CompilingWords {
    asked_each_run: AskedEachRun {
        summary: catalog_key!("check.planning_time.summary.recompile_hint"),
        fix: catalog_key!("check.planning_time.fix.recompile_hint"),
        verify: catalog_key!("core.engines.mssql.query_store.compare_compiles"),
    },
    memory: CompileMemoryWords {
        average: culprit_model::key!("common.metric.compile_memory_average"),
        last: culprit_model::key!("common.metric.compile_memory_last"),
        maximum: culprit_model::key!("common.metric.compile_memory_maximum"),
        caveat: catalog_key!("check.planning_time.caveat.compile_memory"),
    },
    counts: catalog_key!("core.engines.mssql.query_store.first_compile"),
};

/// Whose query IDs the counters of one read have. Neither the run of the server, another name for it nor a group of
/// replicas can stand in for the state of the database.
pub fn compilation_owner(context: &NativeReadContext, query_ids: &QueryIdGeneration) -> Option<QueryIdOwner> {
    context.is_valid().then(|| query_store_owner(&context.target, &context.partition, query_ids)).flatten()
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlQueryCompilation {
    /// Native references are scoped by the capture's database, not a different profile's definition ID.
    pub identity: NativeQueryIdentity,
    /// Which state of that database the query ID belongs to. After a restore, another query can have the same ID.
    pub query_ids: QueryIdGeneration,
    /// Complete bounded original definition, qualified against this exact query incarnation. It may have been
    /// read before these counters; availability is independent and a prefix cannot establish statement policy.
    pub statement: DefinitionPayload,
    pub origin: StatementOrigin,
    pub last_compile_at: String,
    pub compilations: Counter,
    pub average_duration_us: f64,
    /// Independent native last/stage statistics, with no synthetic total CPU or simultaneous owner.
    pub timings: MssqlCompilationTimings,
    pub memory: Option<culprit_model::resources::CompilationMemory>,
    /// The native clock comparison can be negative after clock skew; it is not a measured duration.
    pub seconds_since_first_compile: i64,
    pub reset: culprit_model::ResetMarker,
}
impl MssqlQueryCompilation {
    /// The initial compile belongs to the native query incarnation; it is not duplicated as a second lifetime.
    pub fn first_compile_at(&self) -> Result<String> {
        let value = self
            .identity
            .qualifiers
            .get("initial_compile_at")
            .filter(|value| value.len() <= 64)
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        canonical_time(value)
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Self::identity_key(&self.identity)
    }

    /// A compilation counter belongs to the complete native query incarnation, including its initial compile.
    pub fn identity_key(identity: &NativeQueryIdentity) -> Result<String> {
        query_store_query_incarnation_key(identity)
    }
    pub fn is_valid(&self) -> bool {
        valid_identity(&self.identity)
            && self.query_ids.is_valid()
            && self.statement.is_valid()
            && self.last_compile_at.len() <= 64
            && canonical_time(&self.last_compile_at).is_ok()
            && self.average_duration_us.is_finite()
            && self.average_duration_us >= 0.0
            && self.timings.is_valid()
            && self.memory.as_ref().is_none_or(|memory| memory.is_valid() && memory.is_measured())
            && valid_reset(&self.reset)
    }
}

fn valid_identity(identity: &NativeQueryIdentity) -> bool {
    query_store_query_identity_is_complete(identity)
}

// The six footnote-2 fields below are constant zero on Synapse, not measured zero timing. The other three
// durations have no such sentinel. Keep native edition dispatch in this fixed provider projection.
// https://learn.microsoft.com/sql/relational-databases/system-catalog-views/sys-query-store-query-transact-sql
pub const SYNAPSE_STAGE_TIMING_SENTINELS: &str = "CAST(SERVERPROPERTY('EngineEdition') AS int)=6";

pub fn columns() -> String {
    format!(
        r#"q.last_compile_duration,
 CASE WHEN {sentinel} THEN CAST(NULL AS float) ELSE q.avg_bind_duration END AS avg_bind_duration,
 CASE WHEN {sentinel} THEN CAST(NULL AS bigint) ELSE q.last_bind_duration END AS last_bind_duration,
 CASE WHEN {sentinel} THEN CAST(NULL AS float) ELSE q.avg_bind_cpu_time END AS avg_bind_cpu_time,
 CASE WHEN {sentinel} THEN CAST(NULL AS bigint) ELSE q.last_bind_cpu_time END AS last_bind_cpu_time,
 q.avg_optimize_duration,q.last_optimize_duration,
 CASE WHEN {sentinel} THEN CAST(NULL AS float) ELSE q.avg_optimize_cpu_time END AS avg_optimize_cpu_time,
 CASE WHEN {sentinel} THEN CAST(NULL AS bigint) ELSE q.last_optimize_cpu_time END AS last_optimize_cpu_time"#,
        sentinel = SYNAPSE_STAGE_TIMING_SENTINELS
    )
}

pub fn decode(row: &NativeRow) -> Result<MssqlCompilationTimings, RowError> {
    Ok(MssqlCompilationTimings {
        last_duration_us: optional_count(row, "last_compile_duration")?,
        binding: MssqlCompilationStage {
            average_duration_us: optional_nonnegative_number(row, "avg_bind_duration")?,
            last_duration_us: optional_count(row, "last_bind_duration")?,
            average_cpu_us: optional_nonnegative_number(row, "avg_bind_cpu_time")?,
            last_cpu_us: optional_count(row, "last_bind_cpu_time")?,
        },
        optimization: MssqlCompilationStage {
            average_duration_us: optional_nonnegative_number(row, "avg_optimize_duration")?,
            last_duration_us: optional_count(row, "last_optimize_duration")?,
            average_cpu_us: optional_nonnegative_number(row, "avg_optimize_cpu_time")?,
            last_cpu_us: optional_count(row, "last_optimize_cpu_time")?,
        },
    })
}
