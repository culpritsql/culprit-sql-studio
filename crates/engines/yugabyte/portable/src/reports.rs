//! YugabyteDB statement retries, node measurements and termination records.

use culprit_model::{LocalizedText, workload::CounterScope};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Native retry attempts recorded for one statement population. A call can retry more than once.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct StatementRetryCounts {
    pub total: Option<String>,
    pub conflicts: Option<String>,
    pub read_restarts: Option<String>,
}

impl StatementRetryCounts {
    pub fn recorded(total: Option<String>, conflicts: Option<String>, read_restarts: Option<String>) -> Option<Self> {
        if total.is_none() && conflicts.is_none() && read_restarts.is_none() {
            return None;
        }
        if let Some(total) = total.as_ref() {
            let known = [&conflicts, &read_restarts]
                .into_iter()
                .flatten()
                .try_fold(0u64, |sum, count| sum.checked_add(count.parse().ok()?))?;
            if known > total.parse::<u64>().ok()? {
                return None;
            }
        }
        Some(Self { total, conflicts, read_restarts })
    }
}

/// Shared node measurements, separate from the selected database's pressure signals and workload period.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct NodeResources {
    pub source: LocalizedText,
    pub observed_from: String,
    pub observed_until: String,
    pub nodes_expected: Option<usize>,
    pub partial: bool,
    pub notes: Vec<LocalizedText>,
    pub nodes: Vec<NodeResource>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct NodeResource {
    pub node: String,
    pub available: bool,
    pub cpu_user_fraction: Option<f64>,
    pub cpu_system_fraction: Option<f64>,
    pub host_memory_total_bytes: Option<f64>,
    pub host_memory_available_bytes: Option<f64>,
    pub host_memory_free_bytes: Option<f64>,
    pub process_memory: Option<ProcessMemory>,
}

/// A process's tracked allocation; it is not necessarily RSS or the memory of SQL backend processes.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ProcessMemory {
    pub name: LocalizedText,
    pub tracked_bytes: Option<f64>,
    pub hard_limit: Option<MemoryLimit>,
    pub soft_limit: Option<MemoryLimit>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq)]
#[serde(tag = "kind", content = "bytes", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum MemoryLimit {
    Unlimited,
    Bytes(f64),
}

/// An evictable native buffer of unexpected terminations. It has no complete failure count or workload denominator.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct TerminationHistory {
    pub source: LocalizedText,
    pub requested_start: String,
    pub requested_end: String,
    pub scope: CounterScope,
    pub nodes: Vec<String>,
    pub visibility: LocalizedText,
    pub partial: bool,
    pub notes: Vec<LocalizedText>,
    pub events: Vec<QueryTermination>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct QueryTermination {
    pub query_id: Option<String>,
    pub node: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: String,
    pub reason: TerminationReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
#[serde(rename_all = "kebab-case")]
pub enum TerminationReason {
    TempFileLimit,
    Sigkill,
    Sigsegv,
    Other,
}

impl TerminationReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::TempFileLimit => "Temporary-file limit exceeded",
            Self::Sigkill => "Backend terminated by SIGKILL",
            Self::Sigsegv => "Backend terminated by SIGSEGV",
            Self::Other => "Other native termination",
        }
    }
}

#[cfg(test)]
#[test]
fn export_bindings_reports() {
    let Some(directory) = std::env::var_os("TS_RS_EXPORT_DIR") else { return };
    let config = ts_rs::Config::from_env().with_out_dir(directory);
    StatementRetryCounts::export(&config).unwrap();
    MemoryLimit::export(&config).unwrap();
    NodeResource::export(&config).unwrap();
    NodeResources::export(&config).unwrap();
    ProcessMemory::export(&config).unwrap();
    QueryTermination::export(&config).unwrap();
    TerminationHistory::export(&config).unwrap();
    TerminationReason::export(&config).unwrap();
}
