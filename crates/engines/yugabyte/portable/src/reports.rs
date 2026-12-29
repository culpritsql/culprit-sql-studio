//! YugabyteDB node measurements and termination records.

use culprit_model::{LocalizedText, workload::CounterScope};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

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

pub const CLUSTER_WAITS_DISPLAY_ROWS: usize = 12;

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct NodeResourcesSummary<'a> {
    pub source: &'a LocalizedText,
    pub observed_from: &'a str,
    pub observed_until: &'a str,
    pub nodes_expected: Option<usize>,
    pub nodes_retained: usize,
    pub nodes_available: usize,
    pub nodes_presented: usize,
    pub partial: bool,
    pub notes: &'a [LocalizedText],
    pub nodes: Vec<&'a NodeResource>,
}

impl NodeResources {
    /// Keep unavailable nodes visible even when the retained inventory exceeds the display bound.
    pub fn shown_nodes(&self) -> impl Iterator<Item = &NodeResource> {
        self.nodes
            .iter()
            .filter(|node| !node.available)
            .chain(self.nodes.iter().filter(|node| node.available))
            .take(CLUSTER_WAITS_DISPLAY_ROWS)
    }

    pub fn summary(&self) -> NodeResourcesSummary<'_> {
        let nodes: Vec<_> = self.shown_nodes().collect();
        NodeResourcesSummary {
            source: &self.source,
            observed_from: &self.observed_from,
            observed_until: &self.observed_until,
            nodes_expected: self.nodes_expected,
            nodes_retained: self.nodes.len(),
            nodes_available: self.nodes.iter().filter(|node| node.available).count(),
            nodes_presented: nodes.len(),
            partial: self.partial,
            notes: &self.notes,
            nodes,
        }
    }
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

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct TerminationHistorySummary<'a> {
    pub source: &'a LocalizedText,
    pub requested_start: &'a str,
    pub requested_end: &'a str,
    pub scope: CounterScope,
    pub nodes: &'a [String],
    pub visibility: &'a LocalizedText,
    pub partial: bool,
    pub notes: &'a [LocalizedText],
    pub records_retained: usize,
    pub by_reason: std::collections::BTreeMap<String, usize>,
    pub events: Vec<&'a QueryTermination>,
}

impl TerminationHistory {
    pub fn shown_events(&self) -> impl Iterator<Item = &QueryTermination> {
        self.events.iter().take(CLUSTER_WAITS_DISPLAY_ROWS)
    }

    pub fn summary(&self) -> TerminationHistorySummary<'_> {
        let mut by_reason = std::collections::BTreeMap::new();
        for event in &self.events {
            *by_reason.entry(culprit_model::wire_name(&event.reason)).or_insert(0usize) += 1;
        }
        TerminationHistorySummary {
            source: &self.source,
            requested_start: &self.requested_start,
            requested_end: &self.requested_end,
            scope: self.scope,
            nodes: &self.nodes,
            visibility: &self.visibility,
            partial: self.partial,
            notes: &self.notes,
            records_retained: self.events.len(),
            by_reason,
            events: self.shown_events().collect(),
        }
    }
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
#[ts_rs::writer]
#[test]
fn export_bindings_reports() {
    let Some(directory) = std::env::var_os("TS_RS_EXPORT_DIR") else { return };
    let config = ts_rs::Config::from_env().with_out_dir(directory);
    MemoryLimit::export(&config).unwrap();
    NodeResource::export(&config).unwrap();
    NodeResources::export(&config).unwrap();
    ProcessMemory::export(&config).unwrap();
    QueryTermination::export(&config).unwrap();
    TerminationHistory::export(&config).unwrap();
    TerminationReason::export(&config).unwrap();
}
