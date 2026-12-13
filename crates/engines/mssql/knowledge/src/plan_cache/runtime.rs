//! One original cache handle and the exact native counters it qualifies.
use culprit_model::{
    Counter,
    time::{valid_local_time, valid_reset},
    valid_digest,
    workload::StatementOrigin,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub mod read;
pub mod spills_report;

fn valid_counter(value: &str) -> bool {
    Counter::from_native_decimal(value).is_some()
}

pub use culprit_mssql_portable::reports::statements::CachedStatementIdentity;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CachedStatementContext {
    pub identity: CachedStatementIdentity,
    /// Native compilation database, not the batch text's nullable database or a session default.
    pub database_id: u32,
    pub query_hash: Option<String>,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<String>,
    pub source_text_bytes: Option<String>,
    pub source_text_complete: bool,
}
impl culprit_protocol::derived_diagnosis::CachedStatementEvidence for CachedStatementContext {
    fn is_valid_statement(&self) -> bool {
        self.is_valid()
    }
}

impl CachedStatementContext {
    /// A live activity handle and hash identify this statement within its database and byte range.
    pub fn matches_activity_statement(&self, identity: &culprit_model::NativeIdentity, hash: &str) -> bool {
        self.is_valid()
            && self.query_hash.as_deref().is_some_and(|expected| expected.trim_start_matches("0x") == hash)
            && crate::request_work::mssql_request_statement_identity(
                self.identity.sql_handle.trim_start_matches("0x"),
                self.identity.statement_start_bytes,
                self.identity.statement_end_bytes,
                self.database_id,
            )
            .as_ref()
                == Some(identity)
    }

    /// Exact point-native selector. Neither token equality nor this comparison excludes removal and reuse.
    pub fn matches_locator(&self, other: &Self) -> bool {
        self.is_valid()
            && other.is_valid()
            && self.database_id == other.database_id
            && self.identity.plan_handle.eq_ignore_ascii_case(&other.identity.plan_handle)
            && self.identity.sql_handle.eq_ignore_ascii_case(&other.identity.sql_handle)
            && self.identity.statement_start_bytes == other.identity.statement_start_bytes
            && self.identity.statement_end_bytes == other.identity.statement_end_bytes
    }
    pub fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && self.database_id > 0
            && self.query_hash.as_deref().is_none_or(native_query_hash)
            && self.monitoring_template_id.as_deref().is_none_or(valid_digest)
            && (self.monitoring_template_id.is_none() || self.origin == StatementOrigin::CulpritMonitoring)
            && (!self.source_text_complete || self.source_text_bytes.is_some())
            && self.source_text_bytes.as_deref().is_none_or(valid_counter)
    }
}
pub fn native_query_hash(value: &str) -> bool {
    value.strip_prefix("0x").is_some_and(|hex| hex.len() == 16 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum CachedRuntimeMetric {
    WorkerMicroseconds,
    ElapsedMicroseconds,
    ClrMicroseconds,
    LogicalReads,
    PhysicalReads,
    LogicalWrites,
    Rows,
    /// Native 8 KiB pages spilled by completed executions, not allocated task space or elapsed spill time.
    SpilledPages,
}
impl CachedRuntimeMetric {
    pub const ALL: [Self; 8] = [
        Self::WorkerMicroseconds,
        Self::ElapsedMicroseconds,
        Self::ClrMicroseconds,
        Self::LogicalReads,
        Self::PhysicalReads,
        Self::LogicalWrites,
        Self::Rows,
        Self::SpilledPages,
    ];
    pub const fn is_required(self) -> bool {
        !matches!(self, Self::SpilledPages)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CachedCounterDistribution {
    pub total: String,
    pub last: String,
    pub minimum: String,
    pub maximum: String,
}
impl CachedCounterDistribution {
    fn is_valid(&self) -> bool {
        [&self.total, &self.last, &self.minimum, &self.maximum].into_iter().all(|value| valid_counter(value))
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CachedStatementRuntime {
    pub context: CachedStatementContext,
    pub query_plan_hash: Option<String>,
    /// Unknown for zero native plan handles, whose counters may be unsupported or disabled.
    pub executions: Option<String>,
    /// Microsecond timings have the native DMV's millisecond accuracy. No variance is inferred.
    pub counters: std::collections::BTreeMap<CachedRuntimeMetric, CachedCounterDistribution>,
    pub last_execution_without_offset: Option<String>,
    pub reset: culprit_model::ResetMarker,
}
impl CachedStatementRuntime {
    pub fn measured(&self) -> bool {
        self.context.identity.has_plan_handle()
    }
    pub fn is_complete_scope(&self) -> bool {
        self.measured()
    }
    pub fn is_valid(&self) -> bool {
        self.context.is_valid()
            && self.query_plan_hash.as_deref().is_none_or(native_query_hash)
            && self.executions.as_deref().is_none_or(valid_counter)
            && self.executions.is_some() == self.measured()
            && if self.measured() {
                CachedRuntimeMetric::ALL
                    .iter()
                    .filter(|metric| metric.is_required())
                    .all(|metric| self.counters.contains_key(metric))
                    && self.counters.values().all(CachedCounterDistribution::is_valid)
            } else {
                self.counters.is_empty()
            }
            && self.last_execution_without_offset.as_deref().is_none_or(valid_local_time)
            && valid_reset(&self.reset)
    }
}
