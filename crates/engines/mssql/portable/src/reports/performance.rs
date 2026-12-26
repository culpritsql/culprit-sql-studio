//! SQL Server performance records shared by interpretation and presentation.
use culprit_model::Metric;
use culprit_model::SourceState;
use culprit_model::measurement::CounterUnit;
use culprit_model::native_counters::CounterNature;
use culprit_model::native_counters::CounterRatioIssue;
use culprit_model::native_counters::CounterRatioKind;
use culprit_model::{MeasurementScope, ResetMarker, StateSourceCoverage};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The source of every counter in these reports.
pub const PERFORMANCE_COUNTERS_SOURCE: &str = "performance counters";

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum MssqlResourceGovernorCounterKind {
    WorkloadGroup,
    ResourcePool,
}

/// Native populations remain distinct even when an original identity has been withheld.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PerformanceCounterPopulation {
    SharedServer,
    /// The native bodies keep Server scope; an authenticated pool anchor owns this current population.
    SharedPool,
    SelectedDatabase,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct CounterRatioEntry {
    pub observation_key: String,
    pub kind: CounterRatioKind,
    pub scope: MeasurementScope,
    pub observed_at: Option<String>,
    /// Absent when neither expected native input was observed; the source expectation is not a native object.
    pub native_object: Option<String>,
    pub native_instance: Option<String>,
    pub issues: Vec<CounterRatioIssue>,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct CounterRatioReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub read_complete: bool,
    pub declared_ratios: u32,
    pub presented_ratios: u32,
    pub entries_limited: bool,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<CounterRatioEntry>,
}

/// Families describe native populations. They do not declare the selected database or a causal owner.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum PerformanceCounterFamily {
    Compilation,
    Connections,
    BufferCache,
    WorkspaceMemory,
    PlanCache,
    TemporaryTables,
    TransactionLog,
    LocalSsdCache,
    WorkloadGroup,
    ResourcePool,
    Transactions,
    Concurrency,
    Errors,
    AccessMethods,
    Locks,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct MssqlResourceGovernorCounterContext {
    pub kind: MssqlResourceGovernorCounterKind,
    pub native_group_id: Option<String>,
    pub native_pool_id: Option<String>,
    /// Native DMV local time, independently from the performance counter's unknown reset boundary.
    pub statistics_started_without_offset: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PerformanceCounterAvailability {
    Observed,
    UnknownNativeType,
    RejectedNativeValue,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PerformanceCounterEntry {
    /// Native Resource Governor context only. These are not Azure elastic-pool or database/query identities.
    pub resource_governor: Option<MssqlResourceGovernorCounterContext>,
    pub observation_key: String,
    pub counter_key: String,
    pub field: String,
    pub family: PerformanceCounterFamily,
    pub family_label: String,
    pub availability: PerformanceCounterAvailability,
    pub native_object: String,
    pub native_name: String,
    pub native_instance: Option<String>,
    pub native_type: Option<String>,
    pub observed_at: Option<String>,
    pub scope: MeasurementScope,
    pub nature: CounterNature,
    pub unit: CounterUnit,
    pub reset: ResetMarker,
    /// Exact signed native text is preserved even when it cannot authorize a measurement.
    pub raw_value: String,
    pub metric: Metric,
    pub explanation: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PerformanceCounterReport<Context> {
    pub population: PerformanceCounterPopulation,
    /// Exact original native population labels; never populated for shared _Total rows.
    pub native_database_id: Option<String>,
    pub database: Option<String>,
    pub context: Option<Context>,
    pub native_source: Option<StateSourceCoverage>,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub read_complete: Option<bool>,
    /// Source observations are aggregate sets, independently from the native DMV counter rows inside them.
    pub native_observations: Option<u32>,
    pub observed_observations: u32,
    pub native_counter_rows: Option<u32>,
    pub observed_counter_rows: u32,
    pub presented_counter_rows: u32,
    pub entries_limited: bool,
    /// Requested fields/instances without a retained value, never invented native rows or measured zeroes.
    pub missing_fields: Vec<Metric>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<PerformanceCounterEntry>,
    /// The existing shared fraction policy interprets only source-declared same-read pairs.
    pub ratios: Option<Box<CounterRatioReport>>,
}

impl MssqlResourceGovernorCounterKind {
    pub fn key(self) -> &'static str {
        match self {
            Self::WorkloadGroup => "workload-group",
            Self::ResourcePool => "resource-pool",
        }
    }
}
