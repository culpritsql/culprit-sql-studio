use super::{BuiltinPlan, Snapshot, SnapshotShare};
use crate::model::PlanVariant;
use crate::{NativeQueryCosts, PlanHistory, QueryCosts, QueryStat, Workload};
use culprit_model::redact::{is_valid_timestamp, public, redact_baseline, redact_native_identity};
use culprit_model::sql::redact_sql_for_grammar;
use culprit_model::{
    hide_secrets, without_secrets,
    workload::{CounterSet, RuntimePopulationCatalog},
};

impl SnapshotShare<'_> {
    pub(super) fn workload<E: From<culprit_model::Error>>(
        &self,
        shared: &mut Snapshot,
        redact_nested_plan: &impl Fn(&BuiltinPlan) -> Result<BuiltinPlan, E>,
    ) -> Result<(), E> {
        retain_public_population(&mut shared.runtime_populations);
        let Some(workload) = &mut shared.workload else { return Ok(()) };
        self.workload_metadata(workload);
        let mut rejected_summary = false;
        for query in &mut workload.queries {
            self.query_details(query, redact_nested_plan)?;
            for variant in &mut query.plans {
                rejected_summary |= !self.plan_variant(variant);
            }
        }
        if rejected_summary {
            shared.record_unavailable_evidence(
                culprit_mssql::read_sources::query_store::QUERY_STORE.id,
                culprit_model::message!("view.page_server_reads.invalid"),
            );
        }
        Ok(())
    }

    fn workload_metadata(&self, workload: &mut Workload) {
        let Workload {
            population,
            population_catalog,
            source,
            kind,
            windowed,
            log,
            window_start,
            window_end,
            window_hours,
            total_time_ms,
            total_cpu_ms,
            total_executions,
            query_count,
            recorded_totals,
            contributors,
            queries,
            timeline,
            untracked_time_ms,
            hourly_time_ms,
            min_logged_ms,
            history_inputs,
            counter_set,
            eviction_rounds,
            source_label,
        } = workload;
        // `workload` masks each statement.
        let _: &Vec<QueryStat> = queries;
        public((kind, windowed, log, window_start, window_end, window_hours, total_time_ms, total_cpu_ms));
        public((total_executions, query_count, timeline, untracked_time_ms, hourly_time_ms, min_logged_ms));
        public((recorded_totals, eviction_rounds));
        // It names each query and plan by the native identity that a shared copy leaves out below.
        *contributors = None;
        if let Some(population) = population {
            redact_native_identity(population);
        }
        retain_public_population(population_catalog);
        hide_secrets([source]);
        *source_label = source_label.take().and_then(|mut label| label.share(self.profile.grammar()).then_some(label));
        if let Some(CounterSet { scope, members, complete }) = counter_set {
            public((scope, complete));
            *members = std::mem::take(members)
                .into_iter()
                .map(|(node, epoch)| (without_secrets(&node).into_owned(), epoch))
                .collect();
        }
        for reference in history_inputs {
            redact_baseline(reference);
        }
    }

    /// Whether the variant's page server reads were valid evidence.
    fn plan_variant(&self, variant: &mut PlanVariant) -> bool {
        let PlanVariant {
            native_identity,
            id,
            executions,
            total_time_ms,
            mean_time_ms,
            first_seen,
            last_seen,
            is_forced,
            min_time_ms,
            max_time_ms,
            stddev_time_ms,
            compiled,
            cpu_time_ms,
            logical_reads,
            page_server_reads,
        } = variant;
        public((id, executions, total_time_ms, mean_time_ms, is_forced));
        only_real_times([first_seen, last_seen]);
        public((min_time_ms, max_time_ms, stddev_time_ms, cpu_time_ms, logical_reads));
        *native_identity = None;
        *compiled = None;
        let valid = page_server_reads.as_mut().is_none_or(|reads| self.redaction.page_server_reads(reads).is_ok());
        if !valid {
            *page_server_reads = None;
        }
        valid
    }

    fn query_details<E: From<culprit_model::Error>>(
        &self,
        query: &mut QueryStat,
        redact_nested_plan: &impl Fn(&BuiltinPlan) -> Result<BuiltinPlan, E>,
    ) -> Result<(), E> {
        let QueryStat {
            native_identity,
            native_plan_identity,
            statement: statement_id,
            requests,
            resolved_write_target,
            id,
            query_hash,
            text,
            text_is_cut,
            recompile_on_execution,
            parameters,
            object_name,
            executions,
            total_time_ms,
            mean_time_ms,
            max_time_ms,
            stddev_time_ms,
            cpu_time_ms,
            rows,
            logical_reads,
            physical_reads,
            temporary_work,
            first_seen,
            last_seen,
            plans,
            variant_family,
            plan,
            waits,
            waits_coverage,
            trend,
            spread,
            costs,
            rows_affected,
            plan_id,
            plan_history,
        } = query;
        // `workload` masks each variant.
        let _: &Vec<PlanVariant> = plans;
        public((
            requests,
            id,
            query_hash,
            text_is_cut,
            recompile_on_execution,
            executions,
            total_time_ms,
            mean_time_ms,
        ));
        public((max_time_ms, stddev_time_ms, cpu_time_ms, rows, logical_reads, physical_reads, temporary_work));
        only_real_times([first_seen, last_seen]);
        public((statement_id, variant_family, waits, waits_coverage, trend, spread, rows_affected, plan_id));
        if let Some(costs) = costs {
            self.query_costs(costs);
        }
        // Shared query labels and metrics are not authority for a current native lookup.
        *native_identity = None;
        *native_plan_identity = None;
        *text = self.statement(text);
        let grammar = self.profile.grammar();
        let redact_object = |name: &str| culprit_model::sql::redact_identifier_chain_for_grammar(name, grammar);
        *object_name = object_name.as_deref().and_then(redact_object);
        *resolved_write_target = resolved_write_target.as_deref().and_then(redact_object);
        *parameters =
            parameters.as_deref().map(|declared| grammar.shown_parameters(declared).unwrap_or("?").to_owned());
        *plan = plan.as_ref().map(|plan| self.plan(plan, redact_nested_plan)).transpose()?;
        if let Some(PlanHistory { source, kind, note, captured_plan_id, captured_plan }) = plan_history {
            public((kind, captured_plan_id));
            source.share(grammar);
            note.share(grammar);
            *captured_plan = captured_plan.as_ref().map(|plan| self.plan(plan, redact_nested_plan)).transpose()?;
        }
        Ok(())
    }

    /// A plan's statement is masked with the names of the scan too.
    fn plan<E: From<culprit_model::Error>>(
        &self,
        plan: &BuiltinPlan,
        redact_nested_plan: &impl Fn(&BuiltinPlan) -> Result<BuiltinPlan, E>,
    ) -> Result<BuiltinPlan, E> {
        let mut shared = redact_nested_plan(plan)?;
        if let Some(statement) = plan.statement.as_deref()
            && plan.engine == *self.profile.id
            && shared.statement.as_deref() == Some(&redact_sql_for_grammar(statement, self.profile.grammar()))
        {
            shared.edit_portable(|plan| {
                plan.statement = Some(self.statement(statement));
                Ok(())
            })?;
        }
        Ok(shared)
    }

    fn query_costs(&self, costs: &mut QueryCosts) {
        let QueryCosts { base, native } = costs;
        let culprit_model::workload::QueryCosts {
            preceding_work,
            parallel_workers,
            failed,
            aborted,
            aborted_mean_ms,
            warnings,
            top_error,
            plan_ms,
            plans,
            jit_ms,
            jit_functions,
            log_bytes,
            log_share,
            log_full_pages,
            row_bytes,
        } = base;
        public((preceding_work, parallel_workers, failed, aborted, aborted_mean_ms, warnings));
        public((plan_ms, plans, jit_ms, jit_functions, log_bytes, log_share, log_full_pages, row_bytes));
        match native {
            // Counts, times and sizes. A new engine has to be judged here.
            None | Some(NativeQueryCosts::Mssql(_) | NativeQueryCosts::Yugabyte(_)) => {}
            Some(NativeQueryCosts::Clickhouse(resources)) => resources.redact_examples(),
        }
        if let Some(error) = top_error
            && !error.is_empty()
        {
            *error = self.labels.statement_error(error);
        }
    }
}

/// These times are the source's own text, so anything else it holds stays out.
fn only_real_times(times: [&mut Option<String>; 2]) {
    for time in times {
        time.take_if(|text| !is_valid_timestamp(text));
    }
}

/// Only a valid, unpartitioned catalog proves plan eligibility without exposing endpoints or replica names.
fn retain_public_population(population: &mut Option<RuntimePopulationCatalog>) {
    if !population.as_ref().is_some_and(|catalog| catalog.is_valid() && !catalog.partitioned) {
        *population = None;
    }
}
