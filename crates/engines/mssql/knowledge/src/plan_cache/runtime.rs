//! One original cache handle and the exact native counters it qualifies.
use crate::reads::{ReadRow, Shared, Texts};
use culprit_model::{
    Counter, MeasurementScope, Result,
    time::{valid_local_time, valid_reset},
    valid_digest,
    workload::StatementOrigin,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod locator;
pub mod read;
pub mod spills_report;

pub use culprit_mssql_portable::reports::statements::CachedStatementIdentity;
use culprit_mssql_portable::reports::statements::RowName;
pub use locator::CachedStatementLocator;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CachedStatementContext {
    pub identity: CachedStatementIdentity,
    /// Native compilation database, not the batch text's nullable database or a session default.
    pub database_id: u32,
    pub query_hash: Option<String>,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<String>,
    pub source_text_bytes: Option<Counter>,
    pub source_text_complete: bool,
}
impl CachedStatementContext {
    /// The identity that a request has while it runs this statement.
    pub fn native_statement(&self) -> Option<culprit_model::NativeIdentity> {
        crate::request_work::mssql_request_statement_identity(
            self.identity.sql_handle.for_the_server()?.trim_start_matches("0x"),
            self.identity.statement_start_bytes,
            self.identity.statement_end_bytes,
            self.database_id,
        )
    }

    /// A live activity handle and hash identify this statement within its database and byte range.
    pub fn matches_activity_statement(&self, identity: &culprit_model::NativeIdentity, hash: &str) -> bool {
        self.is_valid()
            && self.query_hash.as_deref().is_some_and(|expected| expected.trim_start_matches("0x") == hash)
            && self.is_statement(identity)
    }

    /// Whether a request with this identity runs exactly this statement.
    pub fn is_statement(&self, identity: &culprit_model::NativeIdentity) -> bool {
        crate::request_work::decode_statement_identity(identity).is_some_and(|place| {
            place.handle.is_same(&self.identity.sql_handle)
                && (place.start, place.end) == (self.identity.statement_start_bytes, self.identity.statement_end_bytes)
                && place.database == self.database_id
        })
    }

    /// Exact point-native selector. Neither token equality nor this comparison excludes removal and reuse.
    pub fn matches_locator(&self, other: &Self) -> bool {
        self.is_valid()
            && other.is_valid()
            && self.database_id == other.database_id
            && self.identity.plan_handle.is_same(&other.identity.plan_handle)
            && self.identity.sql_handle.is_same(&other.identity.sql_handle)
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
    pub total: Counter,
    pub last: Counter,
    pub minimum: Counter,
    pub maximum: Counter,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CachedStatementRuntime {
    pub context: CachedStatementContext,
    pub query_plan_hash: Option<String>,
    /// Unknown for zero native plan handles, whose counters may be unsupported or disabled.
    pub executions: Option<Counter>,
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
}

impl ReadRow for CachedStatementRuntime {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        self.context.identity.row_name().map(RowName::into_text)
    }

    fn is_valid(&self) -> bool {
        self.context.is_valid()
            && self.query_plan_hash.as_deref().is_none_or(native_query_hash)
            && self.executions.is_some() == self.measured()
            && if self.measured() {
                CachedRuntimeMetric::ALL
                    .iter()
                    .filter(|metric| metric.is_required())
                    .all(|metric| self.counters.contains_key(metric))
            } else {
                self.counters.is_empty()
            }
            && self.last_execution_without_offset.as_deref().is_none_or(valid_local_time)
            && valid_reset(&self.reset)
    }
}

#[cfg(test)]
mod tests;
