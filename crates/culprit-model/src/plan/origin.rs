//! Recognize producer-specific groups of fields on the common plan wire, even when the
//! producer is absent. Engine IDs and validation of their values belong to the owners.

use super::{PlanNode, PlanWarning, PortablePlan};
use crate::plan_facts::{RelationalInputKind, RelationalInputProvenance};

/// A read-only view of the producer-specific fields present on one wire plan.
/// Their presence is independent of which engines are installed in the host.
pub struct PlanProducerFields<'a> {
    plan: &'a PortablePlan,
    showplan_fields: bool,
    heap_measurements: bool,
    json_explain_fields: bool,
    hash_columns: bool,
    filesort_fields: bool,
    temporary_table: bool,
    automatic_index: bool,
}

impl PortablePlan {
    pub fn producer_fields(&self) -> PlanProducerFields<'_> {
        let mut fields = PlanProducerFields {
            plan: self,
            showplan_fields: has_statement_fields(self),
            json_explain_fields: self.facts.jit_time_ms.is_some() || !self.facts.trigger_timings.is_empty(),
            filesort_fields: self.facts.sample_source.is_some(),
            heap_measurements: false,
            hash_columns: false,
            temporary_table: false,
            automatic_index: false,
        };
        for node in self.root.preorder() {
            fields.observe(node);
        }
        fields
    }
}

impl<'a> PlanProducerFields<'a> {
    fn observe(&mut self, node: &PlanNode) {
        let facts = node.facts();
        self.showplan_fields = self.showplan_fields || has_operator_fields(node);
        self.json_explain_fields = self.json_explain_fields || has_shared_operator_facts(node);
        self.hash_columns = self.hash_columns || has_hash_columns(node);
        self.filesort_fields = self.filesort_fields || has_filesort_fields(node);
        self.heap_measurements |=
            facts.heap_fetches.is_some() || facts.lossy_heap_blocks.is_some() || facts.exact_heap_blocks.is_some();
        self.temporary_table |= facts.temporary_table.is_some();
        self.automatic_index |= facts.automatic_index.is_some();
    }

    pub fn plan(&self) -> &'a PortablePlan {
        self.plan
    }

    pub fn has_showplan_fields(&self) -> bool {
        self.showplan_fields
    }

    pub fn has_heap_measurements(&self) -> bool {
        self.heap_measurements
    }

    pub fn has_json_explain_fields(&self) -> bool {
        self.json_explain_fields
    }

    pub fn has_hash_columns(&self) -> bool {
        self.hash_columns
    }

    pub fn has_filesort_fields(&self) -> bool {
        self.filesort_fields
    }

    pub fn has_temporary_table(&self) -> bool {
        self.temporary_table
    }

    pub fn has_automatic_index(&self) -> bool {
        self.automatic_index
    }
}

fn has_statement_fields(plan: &PortablePlan) -> bool {
    let facts = &plan.facts;
    has_showplan_warning(&plan.warnings)
        || !plan.index_hints.is_empty()
        || !facts.conversions.is_empty()
        || !facts.changed_columns.is_empty()
        || facts.parameter_context.is_some()
        || facts.memory_grant_feedback.is_some()
        || facts.cardinality_estimator.is_some()
        || facts.cost_threshold_for_parallelism.is_some()
        || facts.server_maxdop.is_some()
        || facts.database_maxdop.is_some()
        || facts.statement_hints.is_some()
        || facts.parallelism_blocker.is_some()
        || facts.optimization_early_abort.is_some()
        || facts.statistics_maintenance.is_some()
        || facts.compiled_parameters.is_some()
        || facts.memory_grant_warning.is_some()
        || facts.query_hash.is_some()
}

fn has_operator_fields(node: &PlanNode) -> bool {
    let facts = node.facts();
    has_showplan_warning(&node.warnings)
        || facts.index_spool.is_some()
        || facts.access_rows.is_some()
        || facts.scan_completion.is_some()
        || facts.estimated_cpu_share.is_some()
        || facts.estimated_execution_mode.is_some()
        || facts.actual_execution_mode.is_some()
        || !facts.conversions.is_empty()
        || facts.serial_execution_count.is_some()
        || facts.hash_build_input.is_some()
        || facts.parallel_operator.is_some()
        || facts.estimated_rows_without_goal.is_some()
        || facts.exchange_spill.is_some()
        || facts.many_to_many.is_some()
        || facts.functions_in_seek_only.is_some()
        || !facts.user_functions.is_empty()
        || !facts.columns_without_statistics.is_empty()
        || facts.relational_input.is_some_and(|input| {
            matches!(input.kind, RelationalInputKind::TableValuedParameter | RelationalInputKind::LocalTableVariable)
                || matches!(
                    input.provenance,
                    RelationalInputProvenance::NativeParameterMetadata | RelationalInputProvenance::NativeDeclaration
                )
        })
}

fn has_hash_columns(node: &PlanNode) -> bool {
    node.facts
        .table_indexes
        .iter()
        .flatten()
        .chain(node.facts.possible_index_columns.iter().flatten())
        .any(|index| index.hash_columns.is_some())
}

fn has_filesort_fields(node: &PlanNode) -> bool {
    let facts = node.facts();
    facts.filesort.is_some()
        || facts.estimated_filtered_percent.is_some()
        || facts.sort_merge_passes.is_some()
        || facts.join_buffer.is_some()
        || facts.join_buffer_join_type.is_some()
        || facts.dependent.is_some()
        || facts.cacheable.is_some()
        || facts.expression_cache
        || !facts.used_key_parts.is_empty()
        || !facts.possible_index_names.is_empty()
}

fn has_showplan_warning(warnings: &[PlanWarning]) -> bool {
    warnings.iter().any(|warning| matches!(warning, PlanWarning::MissingStatistics | PlanWarning::MemoryGrant))
}

fn has_shared_operator_facts(node: &PlanNode) -> bool {
    let facts = &node.facts;
    facts.estimated_rows_per_process.is_some()
        || facts.disk_usage_kb.is_some()
        || facts.sort_space_kb.is_some()
        || facts.rows_removed_by_recheck.is_some()
        || facts.rows_removed_by_filter.is_some()
        || facts.io_read_ms.is_some()
        || facts.io_write_ms.is_some()
        || facts.wal_bytes.is_some()
        || facts.hash_batches.is_some()
        || facts.hash_aggregate_batches.is_some()
        || facts.workers_planned.is_some()
        || facts.workers_launched.is_some()
        || facts.sort_on_disk.is_some()
        || facts.join_filter.is_some()
        || facts.subplan_name.is_some()
        || facts.aggregate_strategy.is_some()
        || facts.parent_relationship.is_some()
}
