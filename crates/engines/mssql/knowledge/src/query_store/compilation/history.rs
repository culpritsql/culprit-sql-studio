//! Query Store compilation counts, timing and memory share the query entry's original lifetime.
use super::{MssqlCompilationTimings, MssqlQueryCompilation};
use crate::{
    query_store::identity::query_identity,
    row::{NativeRow, invalid_data, signed_integer},
};
use culprit_model::{
    Counter, NativeQueryIdentity, ResetMarker, Result,
    plan::{DefinitionPayload, PayloadUnavailable},
    resources::CompilationMemory,
    time::canonical_time,
    workload::StatementOrigin,
};
use culprit_protocol::QueryIdGeneration;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Exact compile totals for one retained Query Store entry. Query Store does not timestamp every compilation, so
/// totals can be compared with windowed runs only when the entry's first compile falls inside that window and the
/// native compilation population matches those runs. `within_window` records time qualification, not that scope proof.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CompileHistory {
    pub count: f64,
    pub total_ms: f64,
    pub first_at: Option<String>,
    pub last_at: Option<String>,
    pub within_window: bool,
    /// Retained per-compilation working memory, over this entry's own lifetime. Never a total or current allocation.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub memory: Option<CompilationMemory>,
}

impl culprit_model::own_facts::OwnQuery for CompileHistory {
    fn compilation_memory(&self) -> Option<CompilationMemory> {
        self.memory
    }
}

pub struct Compilation {
    pub identity: NativeQueryIdentity,
    pub statement: DefinitionPayload,
    pub origin: StatementOrigin,
    pub count: u64,
    pub avg_duration_us: f64,
    pub timings: MssqlCompilationTimings,
    pub memory: Option<CompilationMemory>,
    pub first_at: String,
    pub last_at: String,
    pub seconds_since_first: i64,
}
impl Compilation {
    pub fn decode(row: &NativeRow) -> Result<Self, crate::row::RowError> {
        let identity = query_identity(row)?;
        let memory = CompilationMemory {
            average_kb: crate::row::optional_nonnegative_number(row, "avg_compile_memory_kb")?,
            last_kb: crate::row::optional_nonnegative_number(row, "last_compile_memory_kb")?,
            maximum_kb: crate::row::optional_nonnegative_number(row, "max_compile_memory_kb")?,
        };
        Ok(Self {
            first_at: identity.qualifiers.get("initial_compile_at").cloned().ok_or_else(invalid_data)?,
            identity,
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            origin: StatementOrigin::Unknown,
            count: crate::row::count(row, "count_compiles")?.get(),
            avg_duration_us: crate::row::required_nonnegative_number(row, "avg_compile_duration")?,
            timings: super::decode(row)?,
            memory: memory.is_measured().then_some(memory),
            last_at: canonical_time(&crate::row::text(row, "last_compile")?)?,
            seconds_since_first: signed_integer(row, "compiling_s")?,
        })
    }
    pub fn observation(&self, query_ids: &QueryIdGeneration) -> MssqlQueryCompilation {
        MssqlQueryCompilation {
            identity: self.identity.clone(),
            query_ids: query_ids.clone(),
            statement: self.statement.clone(),
            origin: self.origin,
            last_compile_at: self.last_at.clone(),
            compilations: Counter::new(self.count),
            average_duration_us: self.avg_duration_us,
            timings: self.timings.clone(),
            memory: self.memory,
            seconds_since_first_compile: self.seconds_since_first,
            reset: ResetMarker::Unknown,
        }
    }
    pub fn within_window(&self, minutes: u32) -> bool {
        self.count > 0 && self.seconds_since_first >= 0 && self.seconds_since_first <= i64::from(minutes) * 60
    }
    pub fn history(&self, window_minutes: u32) -> CompileHistory {
        CompileHistory {
            count: self.count as f64,
            total_ms: self.total_ms(),
            first_at: Some(self.first_at.clone()),
            last_at: Some(self.last_at.clone()),
            within_window: self.within_window(window_minutes),
            memory: self.memory,
        }
    }
    pub fn total_ms(&self) -> f64 {
        crate::query_store::sql::milliseconds(self.avg_duration_us * self.count as f64)
    }
}
