//! The facts plan calculations read: recorded by each engine's parser from its native plan, refined by preparation,
//! and stored with the plan. The engine's display properties beside them are for reading only.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod access_rows;
pub use access_rows::PlanAccessRows;
mod execution_count;
pub use execution_count::valid_serial_execution_count;
mod memory_feedback;
pub use memory_feedback::{PlanMemoryGrantFeedback, PlanMemoryGrantFeedbackIssue, PlanMemoryGrantFeedbackState};
mod parameters;
pub use parameters::{
    MAX_PARAMETER_NAME_UTF16, MAX_PARAMETER_TYPE_BYTES, MAX_PLAN_PARAMETER_USES, MAX_PLAN_PARAMETERS, PlanParameter,
    PlanParameterComparison, PlanParameterContext, PlanParameterIssue, PlanParameterUse, PlanParameterUseKind,
    PlanParameterValueState, parameter_name_is_valid, parameter_type_is_valid, redact_parameter_context,
};
mod relational_input;
pub use relational_input::{RelationalInput, RelationalInputKind, RelationalInputProvenance};
mod scan_completion;
pub use scan_completion::{MAX_PLAN_SCAN_THREADS, PlanScanCompletion, PlanScanThread};

/// Execution choices fixed by explicit hints in the selected native statement.
/// Literal values and the original hint text never enter these facts.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(deny_unknown_fields)]
pub struct PlanStatementHints {
    pub maxdop_one: bool,
    pub forced_loop_join: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(deny_unknown_fields)]
pub struct PlanFacts {
    /// The single original request whose terminal record supplied this plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub recorded_execution: Option<crate::Period>,
    /// Protection confirmed by the native provider for this measured execution. An imported or retained plan cannot
    /// establish how Culprit executed it, and therefore leaves this unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub execution_protection: Option<ExecutionProtection>,
    // The values are hidden, by the source that kept the plan or before somebody else got it. They can't justify how
    // selective a filter is.
    #[serde(default, skip_serializing_if = "is_false")]
    #[ts(as = "Option<bool>", optional)]
    pub constants_redacted: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    #[ts(as = "Option<bool>", optional)]
    pub estimated_cost_unavailable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub elapsed_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub cpu_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub planning_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub compile_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub compile_cpu_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub compile_memory_kb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub memory_desired_kb: Option<f64>,
    /// The engine gives a run more memory than its plan names, so the desired amount is only a part of it. A measured
    /// grant always has the whole.
    #[serde(default, skip_serializing_if = "is_false")]
    #[ts(as = "Option<bool>", optional)]
    pub memory_desired_is_partial: bool,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub memory_requested_kb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub memory_granted_kb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub memory_max_used_kb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub memory_grant_wait_ms: Option<f64>,
    /// Native feedback belongs to this selected plan; it establishes neither parameter causation nor current load.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "memory_feedback::deserialize")]
    #[ts(optional)]
    pub memory_grant_feedback: Option<PlanMemoryGrantFeedback>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub udf_elapsed_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub udf_cpu_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "count_number")]
    #[ts(as = "Option<u32>")]
    pub degree_of_parallelism: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "count_number")]
    #[ts(as = "Option<u32>")]
    pub used_threads: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "count_number")]
    #[ts(as = "Option<u32>")]
    pub cardinality_estimator: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub cost_threshold_for_parallelism: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "count_number")]
    #[ts(as = "Option<u32>")]
    pub server_maxdop: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "count_number")]
    #[ts(as = "Option<u32>")]
    pub database_maxdop: Option<u32>,
    /// Recorded before a redaction cut removes the option list from this statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement_hints: Option<PlanStatementHints>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub jit_time_ms: Option<f64>,
    #[serde(default, with = "trigger_measurements")]
    #[ts(as = "Vec<crate::plan::TriggerTiming>")]
    pub trigger_timings: Vec<crate::plan::TriggerTiming>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parallelism_blocker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optimization_early_abort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flavor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_basis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generic_plan_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statistics_maintenance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiled_parameters: Option<String>,
    /// Native parameter metadata from this selected plan, with value availability and a pre-redaction comparison.
    /// The plan's retained/execution provenance remains separate; this does not describe a workload population.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "parameters::deserialize")]
    #[ts(optional)]
    pub parameter_context: Option<PlanParameterContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_grant_warning: Option<String>,
    pub conversions: Vec<PlanConversion>,
    pub changed_columns: Vec<PlanChangedColumn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_identifier: Option<String>,
    /// When the last completed run started. The rows can come from a newer run that hasn't completed: SQL Server
    /// sometimes keeps the plan of a run that is still going or was stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last_run_at: Option<crate::UtcInstant>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>", optional)]
    pub sample_limit_rows: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub virtual_indexes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub sample_source: Option<PlanSampleSource>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ExecutionProtection {
    ReadOnlyTransaction,
    RolledBackTransaction,
}

/// A temporary intermediate result explicitly identified by the selected native plan. This records its
/// operation, never storage placement, allocation size, spill duration or a memory-limit cause.
pub use crate::PlanTemporaryTableUse;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(deny_unknown_fields)]
pub struct PlanNodeFacts {
    /// Positive native row-lock operation. This describes the requested work, not observed contention.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub locks_rows: Option<bool>,
    /// A native index spool established by the plan reader. The portable spool kind alone cannot establish this.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub index_spool: Option<PlanIndexSpool>,
    /// A positive native temporary-table operation. None supplies no positive observation; Unknown preserves
    /// an explicit temporary-table marker whose purpose is not established by its native wrapper.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub temporary_table: Option<PlanTemporaryTableUse>,
    /// MySQL/MariaDB's native filesort strategy, independent of temporary-table use. A filesort can stay in
    /// memory; this flag establishes neither disk I/O nor measured elapsed cost. Missing stays unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub filesort: Option<bool>,
    /// Separately qualified native access estimates and measurements. `PlanNode.rows_read` can contain an
    /// estimated fallback and cannot authorize comparisons requiring actual access provenance.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "access_rows::deserialize")]
    #[ts(optional)]
    pub access_rows: Option<PlanAccessRows>,
    /// Exact native completion counters for a source-established full physical table scan. Other access paths
    /// cannot supply this fact. Completion alone establishes neither the input kind nor its cardinality.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "scan_completion::deserialize")]
    #[ts(optional)]
    pub scan_completion: Option<PlanScanCompletion>,
    /// The input's native kind and how it was established. A variable-shaped name alone does not distinguish a
    /// procedure's table-valued parameter from a local table variable.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "relational_input::deserialize")]
    #[ts(optional)]
    pub relational_input: Option<RelationalInput>,
    /// Positive native actual executions from one explicitly serial coordinator counter population. This is
    /// neither an estimated count nor the absence of observed parallel workers. Consumers must additionally
    /// match the operator's actual execution count within an exactly representable range before normalizing.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "execution_count::deserialize")]
    #[ts(optional)]
    pub serial_execution_count: Option<String>,
    /// Native logical join semantics. Unknown or absent semantics cannot authorize an inner-join diagnosis.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub inner_join: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub join_kind: Option<crate::PlanJoinKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub bitmap_operation: Option<crate::PlanBitmapOperation>,
    /// Native build-input ownership for a nonadaptive inner hash join. This names its original direct child,
    /// not an inferred role from a generic join shape. Serial execution and complete input remain independent.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub hash_build_input: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    #[ts(as = "Option<bool>", optional)]
    pub estimated_rows_unavailable: bool,
    /// The native operator's declared parallel execution context. This does not count observed workers or
    /// establish an actual serial execution population. Missing or malformed native declarations stay unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub parallel_operator: Option<bool>,
    // Number of threads whose execution counts contribute to this operator's total, not requested parallelism.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "count_number")]
    #[ts(as = "Option<u32>")]
    pub parallel_threads: Option<u32>,
    // Statement measurements attributable to this scan, from preparation. A fraction in 0..=1, without rounding.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fraction_number")]
    #[ts(as = "Option<f64>")]
    pub measured_kept_share: Option<f64>,
    // MySQL/MariaDB's own estimate, in percent. A fixed optimizer guess remains distinguishable from a measurement.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "percentage_number")]
    #[ts(as = "Option<f64>")]
    pub estimated_filtered_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selectivity_guess: Option<String>,
    // Why a listed partition may not be read by an execution. Its catalog size cannot establish rows read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_pruning: Option<String>,
    // The catalog's native table kind. Managed storage can require different DDL from ordinary engine tables.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub table_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_method: Option<String>,
    /// Native parent relation kind, when established by the parser.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub relation_kind: Option<crate::PlanRelationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_relationship: Option<PlanParentRelationship>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_execution_mode: Option<PlanExecutionMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_execution_mode: Option<PlanExecutionMode>,
    /// Estimated CPU fraction of the operator's CPU and I/O cost, when both inputs are known.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fraction_number")]
    #[ts(as = "Option<f64>")]
    pub estimated_cpu_share: Option<f64>,
    // PostgreSQL's original per-process estimate, before Culprit normalizes the parallel subtree.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub estimated_rows_per_process: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub disk_usage_kb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub sort_space_kb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "count_number")]
    #[ts(as = "Option<u32>")]
    pub hash_batches: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "count_number")]
    #[ts(as = "Option<u32>")]
    pub hash_aggregate_batches: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub heap_fetches: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub lossy_heap_blocks: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub exact_heap_blocks: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub rows_removed_by_recheck: Option<f64>,
    /// Rows removed by this node's filter per loop, distinct from index rechecks.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub rows_removed_by_filter: Option<f64>,
    /// Recorded read and write time at this node. Neither is exclusive operator time.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub io_read_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub io_write_ms: Option<f64>,
    /// Write-ahead log bytes generated at this node, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "whole_number")]
    #[ts(as = "Option<f64>")]
    pub wal_bytes: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub estimated_rows_without_goal: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "count_number")]
    #[ts(as = "Option<u32>")]
    pub workers_planned: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "count_number")]
    #[ts(as = "Option<u32>")]
    pub workers_launched: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "count_number")]
    #[ts(as = "Option<u32>")]
    pub sort_merge_passes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_on_disk: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exchange_spill: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_buffer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_buffer_join_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_filter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subplan_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregate_strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_missing: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub many_to_many: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anti_join: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cacheable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub functions_in_seek_only: Option<bool>,
    pub expression_cache: bool,
    pub conditions: Vec<String>,
    pub conversions: Vec<PlanConversion>,
    pub user_functions: Vec<String>,
    pub columns_without_statistics: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub used_key_parts: Vec<String>,
    pub possible_index_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub possible_index_columns: Option<Vec<PlanIndexColumns>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_indexes: Option<Vec<PlanIndexColumns>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automatic_index: Option<PlanAutomaticIndex>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub estimated_row_bytes: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub rows_produced_per_join: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_columns: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum PlanIndexSpool {
    Eager,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum PlanParentRelationship {
    Outer,
    Inner,
    SubPlan,
    InitPlan,
    Cte,
    Other(String),
}
impl PlanParentRelationship {
    pub fn from_source(value: &str) -> Self {
        match value {
            "Outer" => Self::Outer,
            "Inner" => Self::Inner,
            "SubPlan" => Self::SubPlan,
            "InitPlan" => Self::InitPlan,
            "CTE" => Self::Cte,
            other => Self::Other(other.into()),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum PlanExecutionMode {
    Row,
    Batch,
    Other(String),
}
impl PlanExecutionMode {
    pub fn from_source(value: &str) -> Self {
        if value.eq_ignore_ascii_case("row") {
            Self::Row
        } else if value.eq_ignore_ascii_case("batch") {
            Self::Batch
        } else {
            Self::Other(value.into())
        }
    }
}

/// Native numbers and older property strings use the same validity rules. Invalid evidence is unknown, never zero.
pub fn nonnegative(value: f64) -> Option<f64> {
    (value.is_finite() && value >= 0.0).then_some(value)
}
pub fn fraction(value: f64) -> Option<f64> {
    nonnegative(value).filter(|v| *v <= 1.0)
}
pub fn percentage(value: f64) -> Option<f64> {
    nonnegative(value).filter(|v| *v <= 100.0)
}
pub fn whole(value: f64) -> Option<f64> {
    nonnegative(value).filter(|v| v.fract() == 0.0)
}
pub fn thread_count(value: f64) -> Option<u32> {
    count(value).filter(|n| *n > 0)
}
pub fn count(value: f64) -> Option<u32> {
    (value.is_finite() && value >= 0.0 && value <= u32::MAX as f64 && value.fract() == 0.0).then_some(value as u32)
}

// The wire remains an optional JSON number. Serde validates imported facts while TypeScript uses that same shape.
mod nonnegative_number {
    use super::*;
    pub fn serialize<S: serde::Serializer>(v: &Option<f64>, s: S) -> Result<S::Ok, S::Error> {
        v.serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<f64>, D::Error> {
        Ok(Option::<f64>::deserialize(d)?.and_then(nonnegative))
    }
}
mod whole_number {
    pub use super::nonnegative_number::serialize;
    use super::*;
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<f64>, D::Error> {
        Ok(Option::<f64>::deserialize(d)?.and_then(whole))
    }
}
mod fraction_number {
    pub use super::nonnegative_number::serialize;
    use super::*;
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<f64>, D::Error> {
        Ok(Option::<f64>::deserialize(d)?.and_then(fraction))
    }
}
mod percentage_number {
    pub use super::nonnegative_number::serialize;
    use super::*;
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<f64>, D::Error> {
        Ok(Option::<f64>::deserialize(d)?.and_then(percentage))
    }
}

/// The pages a node spilled, by its runtime counters.
pub fn spill_pages(node: &super::PlanNode) -> Option<f64> {
    node.runtime.as_ref().and_then(|r| r.spill_pages).and_then(nonnegative)
}

/// Number of participating workers/processes, their total rows and the busiest worker's rows, from the actual worker
/// vector in NodeRuntime.
pub fn parallel_distribution_for(node: &super::PlanNode, includes_leader: bool) -> Option<(usize, f64, f64)> {
    let mut rows = node.runtime.as_ref().map(|r| r.thread_rows.clone()).filter(|rows| rows.len() >= 2)?;
    if rows.iter().any(|v| nonnegative(*v).is_none()) {
        return None;
    }
    if !includes_leader {
        let worker_total: f64 = rows.iter().sum();
        let leader = (node.act_rows.unwrap_or(worker_total) - worker_total).max(0.0);
        rows.push(leader);
    }
    let total: f64 = rows.iter().sum();
    let busiest = rows.iter().copied().fold(0.0, f64::max);
    nonnegative(total)?;
    (rows.len() >= 2).then_some((rows.len(), total, busiest))
}

mod count_number {
    use super::*;
    pub fn serialize<S: serde::Serializer>(v: &Option<u32>, s: S) -> Result<S::Ok, S::Error> {
        v.serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
        Ok(Option::<f64>::deserialize(d)?.and_then(count))
    }
}

mod trigger_measurements {
    use super::*;
    #[derive(Deserialize)]
    struct Input {
        name: String,
        relation: Option<String>,
        time_ms: Option<f64>,
        calls: Option<f64>,
    }
    pub fn serialize<S: serde::Serializer>(value: &[crate::plan::TriggerTiming], s: S) -> Result<S::Ok, S::Error> {
        value.serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<crate::plan::TriggerTiming>, D::Error> {
        Ok(Vec::<Input>::deserialize(d)?
            .into_iter()
            .filter_map(|t| {
                Some(crate::plan::TriggerTiming {
                    name: t.name,
                    relation: t.relation,
                    time_ms: t.time_ms.and_then(nonnegative)?,
                    calls: t.calls.and_then(whole),
                })
            })
            .collect())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanIndexColumns {
    pub name: String,
    pub columns: Vec<String>,
    // Native DocDB hash group; an empty group is range sharded. None means no native sharding evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub hash_columns: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(deny_unknown_fields)]
pub struct PlanAutomaticIndex {
    /// Only a catalog relation can benefit from a permanent replacement. The node's
    /// decoded relation supplies its identity, including any schema and catalog.
    /// A shared copy that hides part of that identity leaves this unknown.
    #[serde(deserialize_with = "Option::deserialize")]
    pub on_catalog_table: Option<bool>,
    pub columns: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum PlanConversionIssue {
    SeekPlan,
    CardinalityEstimate,
    Other(String),
}
impl PlanConversionIssue {
    pub fn from_source(value: &str) -> Self {
        match value {
            "Seek Plan" => Self::SeekPlan,
            "Cardinality Estimate" => Self::CardinalityEstimate,
            v => Self::Other(v.into()),
        }
    }
    fn label(&self) -> &str {
        match self {
            Self::SeekPlan => "Seek Plan",
            Self::CardinalityEstimate => "Cardinality Estimate",
            Self::Other(v) => v,
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanConversion {
    pub issue: PlanConversionIssue,
    pub expression: String,
}
impl PlanConversion {
    pub fn text(&self) -> String {
        format!("{}: {}", self.issue.label(), self.expression)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(deny_unknown_fields)]
pub struct PlanChangedColumn {
    /// An explicit catalog qualifier must still match when a saved conversion is re-evaluated.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub catalog: Option<crate::SqlIdent>,
    pub schema: Option<crate::SqlIdent>,
    pub table: crate::SqlIdent,
    pub column: crate::SqlIdent,
    pub data_type: String,
}
impl PlanChangedColumn {
    /// An omitted or withheld schema cannot suppress a conversion on another relation.
    pub fn resolves(&self, reference: &crate::PlanColumnReference, target: &str) -> bool {
        let Some(relation) = reference.catalog_relation() else { return false };
        self.catalog == relation.catalog
            && self
                .schema
                .as_ref()
                .zip(relation.schema.as_ref())
                .is_some_and(|(current, observed)| current.as_str().eq_ignore_ascii_case(observed.as_str()))
            && self.table.as_str().eq_ignore_ascii_case(relation.relation.as_str())
            && self.column.as_str().eq_ignore_ascii_case(reference.column.as_str())
            && Self::same_type(&self.data_type, target)
    }

    /// The length of a character type does not change its conversion family.
    pub fn same_type(current: &str, target: &str) -> bool {
        let normalize = |value: &str| value.to_ascii_lowercase().replace(' ', "");
        let (current, target) = (normalize(current), normalize(target));
        let base = current.split('(').next();
        current == target
            || (matches!(base, Some("varchar" | "nvarchar" | "char" | "nchar")) && base == target.split('(').next())
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// The native recorded run used to estimate a statement's plan.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum PlanSampleSource {
    Digest,
    History,
    SlowLog,
}

impl PlanSampleSource {
    pub fn message(self) -> crate::i18n::Message {
        match self {
            Self::Digest => crate::message!("core.plan.sample.digest"),
            Self::History => crate::message!("core.plan.sample.history"),
            Self::SlowLog => crate::message!("core.plan.sample.slow_log"),
        }
    }

    pub fn sentence(self) -> String {
        self.message().render()
    }
}

#[cfg(test)]
mod operator_measurement_tests {
    use super::PlanNodeFacts;
    use serde_json::json;

    #[test]
    fn invalid_imported_ratios_times_rows_and_byte_counts_are_unknown() {
        let original = PlanNodeFacts::default();
        let mut wire = serde_json::to_value(&original).unwrap();
        for (field, invalid) in [
            ("estimated_cpu_share", 1.01),
            ("rows_removed_by_filter", -3.0),
            ("io_read_ms", -1.5),
            ("io_write_ms", -1.0),
            ("wal_bytes", 0.25),
        ] {
            assert!(wire.get(field).is_none());
            wire[field] = json!(invalid);
        }
        let admitted: PlanNodeFacts = serde_json::from_value(wire).unwrap();
        assert_eq!(admitted, original);
    }
}
