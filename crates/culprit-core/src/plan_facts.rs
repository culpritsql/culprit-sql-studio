//! The facts plan calculations read: recorded by each engine's parser from its native plan, refined by preparation,
//! and stored with the plan. The engine's display properties beside them are for reading only.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::engines::admission_ids;

mod access_rows;
pub use access_rows::PlanAccessRows;
mod execution_count;
mod memory_feedback;
pub use memory_feedback::{PlanMemoryGrantFeedback, PlanMemoryGrantFeedbackIssue, PlanMemoryGrantFeedbackState};
mod parameters;
pub use parameters::{
    MAX_PARAMETER_NAME_UTF16, MAX_PARAMETER_TYPE_BYTES, MAX_PLAN_PARAMETER_USES, MAX_PLAN_PARAMETERS, PlanParameter,
    PlanParameterComparison, PlanParameterContext, PlanParameterIssue, PlanParameterUse, PlanParameterUseKind,
    PlanParameterValueState, parameter_name_is_valid, parameter_type_is_valid,
};
mod relational_input;
pub use relational_input::{RelationalInput, RelationalInputKind, RelationalInputProvenance};
mod scan_completion;
pub use scan_completion::{MAX_PLAN_SCAN_THREADS, PlanScanCompletion, PlanScanThread};

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(validate = Self::admit_native_options)]
pub struct PlanFacts {
    /// The single original request whose terminal record supplied this plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub recorded_execution: Option<crate::changes::Period>,
    /// Bounded type metadata observed when this plan was read. It describes the current catalog at its own clock,
    /// never the schema used at compilation, live input contents, parameter cardinality or a cause of the plan.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "current_type_schema")]
    #[ts(optional)]
    pub current_type_schema: Option<Box<crate::telemetry::MssqlCurrentTypeSchema>>,
    /// Protection confirmed by the native provider for this measured execution. An imported or retained plan cannot
    /// establish how Culprit executed it, and therefore leaves this unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub execution_protection: Option<ExecutionProtection>,
    // The source removed constants from the stored plan; selectivity cannot be justified by those hidden values.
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
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>")]
    pub jit_time_ms: Option<f64>,
    #[serde(default, with = "trigger_measurements")]
    #[ts(as = "Vec<crate::actual::TriggerTiming>")]
    pub trigger_timings: Vec<crate::actual::TriggerTiming>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last_run_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nonnegative_number")]
    #[ts(as = "Option<f64>", optional)]
    pub sample_limit_rows: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub virtual_indexes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub docdb: Option<crate::signals::DocdbMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub sample_source: Option<PlanSampleSource>,
}

impl PlanFacts {
    fn has_showplan_metadata(&self) -> bool {
        // Typed native choices and settings can authorize format-specific advice. Normalized measurements keep
        // their ordinary meaning with any producer, even when only the Showplan reader reports them today.
        self.cardinality_estimator.is_some()
            || self.cost_threshold_for_parallelism.is_some()
            || self.server_maxdop.is_some()
            || self.database_maxdop.is_some()
            || self.parallelism_blocker.is_some()
            || self.optimization_early_abort.is_some()
            || self.statistics_maintenance.is_some()
            || self.compiled_parameters.is_some()
            || self.memory_grant_warning.is_some()
            || self.query_hash.is_some()
    }

    fn admit_native_options(&self, visitor: &mut crate::OwnerVisitor<'_, crate::EngineId>) -> crate::OwnerWalkResult {
        if self.has_showplan_metadata() {
            visitor.claim(&admission_ids::MSSQL)?;
        }
        if self.jit_time_ms.is_some() || !self.trigger_timings.is_empty() {
            visitor.check_context(admission_ids::pg_format_owner)?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum ExecutionProtection {
    ReadOnlyTransaction,
    RolledBackTransaction,
}

/// A temporary intermediate result explicitly identified by the selected native plan. This records its
/// operation, never storage placement, allocation size, spill duration or a memory-limit cause.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(fixed = admission_ids::MYSQL)]
pub enum PlanTemporaryTableUse {
    Grouping,
    DuplicateRemoval,
    Ordering,
    Materialization,
    Unknown,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(validate = Self::admit_native_options)]
pub struct PlanNodeFacts {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_parent: Option<String>,
    // The catalog's native table kind. Managed storage can require different DDL from ordinary engine tables.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub table_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_method: Option<String>,
    /// Only an original owned native Showplan Object IndexKind can establish this kind. Current catalog names cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub mssql_index_parent_kind: Option<crate::telemetry::MssqlIndexParentKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_relationship: Option<PlanParentRelationship>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_execution_mode: Option<PlanExecutionMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_execution_mode: Option<PlanExecutionMode>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub docdb: Option<crate::signals::DocdbMetrics>,
}

impl PlanNodeFacts {
    fn has_showplan_operator_metadata(&self) -> bool {
        self.serial_execution_count.is_some()
            || self.hash_build_input.is_some()
            || self.parallel_operator.is_some()
            || self.estimated_rows_without_goal.is_some()
            || self.exchange_spill.is_some()
            || self.many_to_many.is_some()
            || self.functions_in_seek_only.is_some()
            || !self.user_functions.is_empty()
            || !self.columns_without_statistics.is_empty()
    }

    fn has_mysql_operator_metadata(&self) -> bool {
        self.filesort.is_some()
            || self.estimated_filtered_percent.is_some()
            || self.sort_merge_passes.is_some()
            || self.join_buffer.is_some()
            || self.join_buffer_join_type.is_some()
            || self.dependent.is_some()
            || self.cacheable.is_some()
            || self.expression_cache
            || !self.used_key_parts.is_empty()
            || !self.possible_index_names.is_empty()
    }

    fn has_shared_pg_operator_metadata(&self) -> bool {
        self.estimated_rows_per_process.is_some()
            || self.hash_batches.is_some()
            || self.hash_aggregate_batches.is_some()
            || self.workers_planned.is_some()
            || self.workers_launched.is_some()
            || self.rows_removed_by_recheck.is_some()
            || self.disk_usage_kb.is_some()
            || self.sort_space_kb.is_some()
            || self.sort_on_disk.is_some()
            || self.join_filter.is_some()
            || self.subplan_name.is_some()
            || self.aggregate_strategy.is_some()
    }

    fn admit_native_options(&self, visitor: &mut crate::OwnerVisitor<'_, crate::EngineId>) -> crate::OwnerWalkResult {
        if self.has_showplan_operator_metadata() {
            visitor.claim(&admission_ids::MSSQL)?;
        }
        if self.has_mysql_operator_metadata() {
            visitor.claim(&admission_ids::MYSQL)?;
        }
        // The YugabyteDB codec clears these heap counters but keeps the shared execution shape.
        if self.heap_fetches.is_some() || self.lossy_heap_blocks.is_some() || self.exact_heap_blocks.is_some() {
            visitor.claim(&admission_ids::POSTGRES)?;
        }
        if self.has_shared_pg_operator_metadata() {
            visitor.check_context(admission_ids::pg_format_owner)?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(fixed = admission_ids::MSSQL)]
pub enum PlanIndexSpool {
    Eager,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(context = admission_ids::pg_format_owner)]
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
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(fixed = admission_ids::MSSQL)]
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
pub fn spill_pages(node: &crate::PlanNode) -> Option<f64> {
    node.runtime.as_ref().and_then(|r| r.spill_pages).and_then(nonnegative)
}

/// Number of participating workers/processes, their total rows and the busiest worker's rows, from the actual worker
/// vector in NodeRuntime.
pub fn parallel_distribution(node: &crate::PlanNode, engine: crate::Engine) -> Option<(usize, f64, f64)> {
    let roster = crate::Roster::new([engine]).expect("one plan owner");
    let owner = roster.require(&engine).expect("the plan owner was installed");
    parallel_distribution_for(node, owner.spec().parallel_thread_rows_include_leader())
}

pub fn parallel_distribution_for(node: &crate::PlanNode, includes_leader: Option<bool>) -> Option<(usize, f64, f64)> {
    let includes_leader = includes_leader?;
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
    pub fn serialize<S: serde::Serializer>(value: &[crate::actual::TriggerTiming], s: S) -> Result<S::Ok, S::Error> {
        value.serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<crate::actual::TriggerTiming>, D::Error> {
        Ok(Vec::<Input>::deserialize(d)?
            .into_iter()
            .filter_map(|t| {
                Some(crate::actual::TriggerTiming {
                    name: t.name,
                    relation: t.relation,
                    time_ms: t.time_ms.and_then(nonnegative)?,
                    calls: t.calls.and_then(whole),
                })
            })
            .collect())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub struct PlanIndexColumns {
    pub name: String,
    pub columns: Vec<String>,
    // Native DocDB hash group; an empty group is range sharded. None means no native sharding evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub hash_columns: Option<Vec<String>>,
}

impl PlanIndexColumns {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        self.hash_columns.is_some().then_some(admission_ids::YUGABYTE)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(fixed = admission_ids::SQLITE)]
pub struct PlanAutomaticIndex {
    pub table: String,
    pub columns: Vec<String>,
}
impl PlanAutomaticIndex {
    /// SQLite's `table(col, col)` description.
    pub fn from_description(value: &str) -> Option<Self> {
        let (table, cols) = value.split_once('(')?;
        let columns = cols
            .trim_end_matches(')')
            .split(',')
            .filter_map(|c| {
                let name: String = c.trim().chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                (!name.is_empty()).then_some(name)
            })
            .collect();
        Some(Self { table: table.trim().into(), columns })
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(context = admission_ids::mssql_owner)]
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
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(fixed = admission_ids::MSSQL)]
pub struct PlanConversion {
    pub issue: PlanConversionIssue,
    pub expression: String,
}
impl PlanConversion {
    pub fn text(&self) -> String {
        format!("{}: {}", self.issue.label(), self.expression)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(fixed = admission_ids::MSSQL)]
pub struct PlanChangedColumn {
    pub schema: Option<String>,
    pub table: String,
    pub column: String,
    pub data_type: String,
}
fn current_type_schema<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Box<crate::telemetry::MssqlCurrentTypeSchema>>, D::Error> {
    Ok(Option::<Box<crate::telemetry::MssqlCurrentTypeSchema>>::deserialize(deserializer)?
        .filter(|schema| schema.is_valid()))
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// The native recorded run used to estimate a statement's plan.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(fixed = admission_ids::MYSQL)]
pub enum PlanSampleSource {
    Digest,
    History,
    SlowLog,
}

impl PlanSampleSource {
    pub fn sentence(self) -> String {
        match self {
            Self::Digest => crate::t!("provider.mysql.plans.sample.digest"),
            Self::History => crate::t!("provider.mysql.plans.sample.history"),
            Self::SlowLog => crate::t!("provider.mysql.plans.sample.slow_log"),
        }
    }
}

#[cfg(all(test, feature = "telemetry"))]
mod native_admission_tests;

#[cfg(all(test, feature = "telemetry"))]
mod admission_tests {
    use crate::{Engine, Report, ResolvedReport, Roster, builtin_roster, engines::ValueAdmissionError};

    fn sqlite_report() -> Report {
        serde_json::from_str(include_str!("../../../fixtures/sqlite-demo.report.json")).unwrap()
    }

    #[test]
    fn a_showplan_cache_verdict_keeps_its_owner_without_parameter_rows() {
        let sqlite = Roster::new([Engine::Sqlite]).unwrap();
        let mut plan = sqlite_report().snapshot.workload.unwrap().queries.into_iter().find_map(|q| q.plan).unwrap();
        let sql_server = Roster::new([Engine::Mssql]).unwrap();
        let native: crate::Snapshot = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
        let native_plan = native.queries().iter().find_map(|q| q.plan.as_ref()).unwrap();
        assert_eq!(sql_server.admit_value(native_plan), Ok(()));
        assert_eq!(sqlite.admit_value(&plan), Ok(()));

        let parameters = super::PlanParameterContext {
            retrieved_from_cache: Some(false),
            parameters: vec![],
            uses: vec![],
            issues: vec![],
        };
        assert!(parameters.is_valid());
        plan.facts_mut().parameter_context = Some(parameters);
        assert_eq!(
            sqlite.admit_value(&plan),
            Err(ValueAdmissionError::Refused(sqlite.resolve(&Engine::Mssql).unwrap_err()))
        );
        assert_eq!(builtin_roster().admit_value(&plan), Ok(()));
    }

    #[test]
    fn postgres_plan_metadata_uses_the_yugabyte_producer_when_shared() {
        let owned: crate::Snapshot =
            serde_json::from_str(include_str!("../../../fixtures/yugabyte-demo.json")).unwrap();
        let mut plan = owned.queries().iter().find_map(|q| q.plan.clone()).unwrap();
        let yugabyte = Roster::new([Engine::Yugabyte]).unwrap();
        assert_eq!(yugabyte.admit_value(&plan), Ok(()));

        plan.root.facts_mut().estimated_rows_per_process = Some(0.0);
        assert_eq!(yugabyte.admit_value(&plan), Ok(()));
        plan.root.facts_mut().heap_fetches = Some(0.0);
        assert_eq!(
            yugabyte.admit_value(&plan),
            Err(ValueAdmissionError::Refused(yugabyte.resolve(&Engine::Postgres).unwrap_err()))
        );
    }

    #[test]
    fn coverage_only_suspect_pages_retain_the_sql_server_owner() {
        let sqlite = Roster::new([Engine::Sqlite]).unwrap();
        let mut report = sqlite_report();
        assert!(ResolvedReport::resolve(&report, &sqlite).is_ok());

        report.operational.suspect_pages = Some(Box::new(
            serde_json::from_value(serde_json::json!({
                "source_state": "unavailable",
                "title": "",
                "summary": "",
                "metrics": [],
                "limitations": []
            }))
            .unwrap(),
        ));
        assert_eq!(ResolvedReport::resolve(&report, &sqlite).err(), sqlite.resolve(&Engine::Mssql).err());
        assert!(ResolvedReport::resolve(&report, &builtin_roster()).is_ok());
    }

    #[test]
    fn explicit_false_filesort_still_claims_mysql() {
        let sqlite = Roster::new([Engine::Sqlite]).unwrap();
        let mut plan =
            sqlite_report().snapshot.workload.unwrap().queries.into_iter().find_map(|query| query.plan).unwrap();
        assert_eq!(sqlite.admit_value(&plan), Ok(()));

        plan.root.facts_mut().filesort = Some(false);
        assert_eq!(
            sqlite.admit_value(&plan),
            Err(ValueAdmissionError::Refused(sqlite.resolve(&Engine::Mysql).unwrap_err()))
        );
        assert_eq!(builtin_roster().admit_value(&plan), Ok(()));
    }
}
