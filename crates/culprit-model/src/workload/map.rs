//! Convert an owner's query evidence without changing the enclosing workload or its order.
use super::{PlanHistory, QueryStat, Workload};
use crate::Result;

/// The fields whose representations depend on the plan, counters and measurements of a source.
pub struct QueryEvidence<P, C, V, W> {
    pub plan: Option<P>,
    pub plan_history: Option<PlanHistory<P>>,
    pub plans: Vec<V>,
    pub costs: Option<C>,
    pub waits: Vec<W>,
}

impl<P, C, V, W> Workload<P, C, V, W> {
    pub fn try_map_queries<Plan, Costs, Variant, Wait>(
        self,
        mut map: impl FnMut(usize, QueryStat<P, C, V, W>) -> Result<QueryStat<Plan, Costs, Variant, Wait>>,
    ) -> Result<Workload<Plan, Costs, Variant, Wait>> {
        // Each row can carry two plans. Keep the by-value conversion out of nested iterator
        // adapters so a provider scan on a bounded executor stack only moves one row at a time.
        let mut queries = Vec::with_capacity(self.queries.len());
        for (position, row) in self.queries.into_iter().enumerate() {
            queries.push(map(position, row)?);
        }
        Ok(Workload {
            population: self.population,
            population_catalog: self.population_catalog,
            source: self.source,
            kind: self.kind,
            windowed: self.windowed,
            log: self.log,
            window_start: self.window_start,
            window_end: self.window_end,
            window_hours: self.window_hours,
            total_time_ms: self.total_time_ms,
            total_cpu_ms: self.total_cpu_ms,
            total_executions: self.total_executions,
            query_count: self.query_count,
            recorded_totals: self.recorded_totals,
            contributors: self.contributors,
            queries,
            timeline: self.timeline,
            untracked_time_ms: self.untracked_time_ms,
            hourly_time_ms: self.hourly_time_ms,
            min_logged_ms: self.min_logged_ms,
            history_inputs: self.history_inputs,
            counter_set: self.counter_set,
            eviction_rounds: self.eviction_rounds,
            source_label: self.source_label,
        })
    }
}

impl<P, C, V, W> QueryStat<P, C, V, W> {
    pub fn try_map_evidence<Plan, Costs, Variant, Wait>(
        self,
        map: impl FnOnce(&str, Option<&str>, QueryEvidence<P, C, V, W>) -> Result<QueryEvidence<Plan, Costs, Variant, Wait>>,
    ) -> Result<QueryStat<Plan, Costs, Variant, Wait>> {
        let evidence = map(
            &self.id,
            self.plan_id.as_deref(),
            QueryEvidence {
                plan: self.plan,
                plan_history: self.plan_history,
                plans: self.plans,
                costs: self.costs,
                waits: self.waits,
            },
        )?;
        Ok(QueryStat {
            native_identity: self.native_identity,
            native_plan_identity: self.native_plan_identity,
            statement: self.statement,
            requests: self.requests,
            resolved_write_target: self.resolved_write_target,
            id: self.id,
            query_hash: self.query_hash,
            text: self.text,
            recompile_on_execution: self.recompile_on_execution,
            text_is_cut: self.text_is_cut,
            parameters: self.parameters,
            object_name: self.object_name,
            executions: self.executions,
            total_time_ms: self.total_time_ms,
            mean_time_ms: self.mean_time_ms,
            max_time_ms: self.max_time_ms,
            stddev_time_ms: self.stddev_time_ms,
            cpu_time_ms: self.cpu_time_ms,
            rows: self.rows,
            logical_reads: self.logical_reads,
            physical_reads: self.physical_reads,
            temporary_work: self.temporary_work,
            first_seen: self.first_seen,
            last_seen: self.last_seen,
            plans: evidence.plans,
            variant_family: self.variant_family,
            plan: evidence.plan,
            waits: evidence.waits,
            waits_coverage: self.waits_coverage,
            trend: self.trend,
            spread: self.spread,
            costs: evidence.costs,
            rows_affected: self.rows_affected,
            plan_id: self.plan_id,
            plan_history: evidence.plan_history,
        })
    }
}

impl<R> super::PlanVariant<R> {
    /// Move only the native companion. The measured plan and its identity stay together.
    pub fn map_remote_reads<T>(self, map: impl FnOnce(Option<Box<R>>) -> Option<Box<T>>) -> super::PlanVariant<T> {
        super::PlanVariant {
            native_identity: self.native_identity,
            id: self.id,
            executions: self.executions,
            total_time_ms: self.total_time_ms,
            mean_time_ms: self.mean_time_ms,
            first_seen: self.first_seen,
            last_seen: self.last_seen,
            is_forced: self.is_forced,
            min_time_ms: self.min_time_ms,
            max_time_ms: self.max_time_ms,
            stddev_time_ms: self.stddev_time_ms,
            compiled: self.compiled,
            cpu_time_ms: self.cpu_time_ms,
            logical_reads: self.logical_reads,
            page_server_reads: map(self.page_server_reads),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::workload::{NoRemoteReads, PlanVariant};
    use serde_json::json;

    #[test]
    fn separating_remote_page_evidence_preserves_the_portable_plan_exactly() {
        let wire = json!({
            "id": "p1", "executions": 3.0, "total_time_ms": 6.0, "mean_time_ms": 2.0,
            "first_seen": null, "last_seen": null, "is_forced": false, "min_time_ms": 1.0, "max_time_ms": 3.0,
            "stddev_time_ms": null, "compiled": null, "cpu_time_ms": 0.0, "logical_reads": null,
            "page_server_reads": 0
        });
        assert!(serde_json::from_value::<PlanVariant>(wire.clone()).is_err());
        let variant: PlanVariant<u64> = serde_json::from_value(wire.clone()).unwrap();
        let mut captured = None;
        let portable = variant.map_remote_reads::<NoRemoteReads>(|reads| {
            captured = reads;
            None
        });
        let mut expected = wire.clone();
        expected.as_object_mut().unwrap().remove("page_server_reads");
        assert_eq!(serde_json::to_value(&portable).unwrap(), expected);
        let reopened: PlanVariant = serde_json::from_value(expected).unwrap();
        let restored = reopened.map_remote_reads(|_| captured);
        assert_eq!(serde_json::to_value(restored).unwrap(), wire);
    }
}
