//! Project qualified application measurements. A missing plan cannot be reconstructed
//! from another variant, and the engine owns interpretation of remote-page evidence.
use super::{
    Limit, Limitation, NativeGroup, NativePlanFacts, Plan, PlanVariant, PlanWire, QueryStat, RemoteSummary, Result,
    RuntimePageStatistics, RuntimeRow, TelemetryInterval, invalid, locate_error,
};
use crate::original_projection::window::Query;
use culprit_model::{
    derived_diagnosis::runtime::{RuntimeSummary, runtime_temporary_space},
    plan::DefinitionPayload,
    runtime_measurement::RuntimeMetricKey,
    workload::{PlanHistory, PlanHistoryKind, Spread},
};

impl Plan<'_> {
    pub fn parse<F: NativePlanFacts>(
        self,
        parse: impl Fn(&str) -> Result<Option<PlanWire<F>>>,
        limitations: &mut Vec<Limitation>,
    ) -> Result<Option<PlanWire<F>>> {
        if let DefinitionPayload::Available { text, .. } = self.payload
            && let Some(mut plan) = parse(text)?
        {
            plan.facts_mut().constants_redacted = true;
            return Ok(Some(plan));
        }
        limitations.push(Limitation::new(Some(self.id.to_owned()), Limit::PlanUnavailable));
        Ok(None)
    }
}

pub(super) fn project<Row, Pages: RuntimePageStatistics, F: NativePlanFacts, C, R, W>(
    source: &str,
    interval: &TelemetryInterval,
    id: &str,
    groups: &[&NativeGroup<'_, Row, Pages>],
    parse: impl Fn(&str) -> Result<Option<PlanWire<F>>>,
    remote: RemoteSummary<Row, Pages, R>,
    limitations: &mut Vec<Limitation>,
) -> Result<Option<Query<PlanWire<F>, C, R, W>>> {
    let Some(first) = groups.first() else { return Err(locate_error!(invalid())) };
    let fragments = groups.iter().flat_map(|group| group.rows.iter().copied()).collect::<Vec<_>>();
    let Some(total) = aggregate(interval, id, &fragments, limitations)? else { return Ok(None) };
    let mut variants = Vec::new();
    let mut captured: Option<(f64, String, Option<PlanWire<F>>)> = None;
    for group in groups {
        let Some(definition) = group.plan else { continue };
        let Some(part) = aggregate(interval, definition.id, &group.rows, limitations)? else { continue };
        let parsed = definition.parse(&parse, limitations)?;
        let Some((executions, total_time_ms, mean_time_ms)) = part.stats.known_runtime() else { continue };
        variants.push(PlanVariant {
            native_identity: Some(definition.identity.clone()),
            id: definition.id.to_owned(),
            executions,
            total_time_ms,
            mean_time_ms,
            first_seen: part.first,
            last_seen: part.last,
            // Definitions do not capture a typed forcing observation. Missing source evidence is not false.
            is_forced: None,
            min_time_ms: part.stats.min_ms,
            max_time_ms: part.stats.max_ms,
            stddev_time_ms: part.stddev,
            compiled: parsed.as_ref().and_then(|plan| plan.facts().compiled_parameters.clone()),
            cpu_time_ms: part.cpu,
            logical_reads: None,
            page_server_reads: remote(&group.rows, limitations),
        });
        if captured
            .as_ref()
            .is_none_or(|(time, id, _)| total_time_ms > *time || total_time_ms == *time && definition.id < id.as_str())
        {
            captured = Some((total_time_ms, definition.id.to_owned(), parsed));
        }
    }
    variants
        .sort_by(|left, right| right.total_time_ms.total_cmp(&left.total_time_ms).then_with(|| left.id.cmp(&right.id)));
    let (plan_id, plan) = captured.map(|(_, id, plan)| (Some(id), plan)).unwrap_or_default();
    let history = (!variants.is_empty()).then(|| PlanHistory {
        source: culprit_model::LocalizedText::raw(source.to_owned()),
        kind: PlanHistoryKind::Workload,
        note: culprit_model::LocalizedText::new(culprit_model::message!("engine.collected_analysis.plan_population")),
        captured_plan_id: plan_id.clone(),
        captured_plan: None,
    });
    let DefinitionPayload::Available { text, .. } = first.query.sql else { return Err(locate_error!(invalid())) };
    let temporary_work = runtime_temporary_space(fragments.iter().map(|(_, row)| *row), source);
    if temporary_work.is_none()
        && fragments.iter().any(|(_, row)| row.metric(&RuntimeMetricKey::TemporaryStorage).is_some())
    {
        limitations.push(Limitation::new(Some(id.into()), Limit::MetricNotProjected));
    }
    let native_plan_identity = plan
        .as_ref()
        .and_then(|_| {
            groups.iter().filter_map(|group| group.plan).find(|definition| Some(definition.id) == plan_id.as_deref())
        })
        .map(|definition| definition.identity.clone());
    let Some((executions, total_time_ms, mean_time_ms)) = total.stats.known_runtime() else { return Ok(None) };
    Ok(Some(QueryStat {
        recompile_on_execution: None,
        native_identity: Some(first.query.identity.clone()),
        native_plan_identity,
        id: id.into(),
        text: text.clone(),
        query_hash: None,
        parameters: None,
        object_name: None,
        executions,
        total_time_ms,
        mean_time_ms,
        max_time_ms: total.stats.max_ms,
        stddev_time_ms: total.stddev,
        cpu_time_ms: total.cpu,
        rows: total.rows,
        logical_reads: None,
        physical_reads: None,
        temporary_work,
        first_seen: total.first,
        last_seen: total.last,
        plans: variants,
        plan,
        waits: vec![],
        waits_coverage: None,
        trend: None,
        spread: Some(Spread { min_ms: total.stats.min_ms, ..Default::default() }),
        costs: None,
        rows_affected: None,
        plan_id,
        plan_history: history,
        variant_family: first.query.variant_family.cloned(),
        requests: None,
        resolved_write_target: None,
    }))
}

fn aggregate<Row, Pages>(
    interval: &TelemetryInterval,
    id: &str,
    fragments: &[RuntimeRow<'_, Row, Pages>],
    limitations: &mut Vec<Limitation>,
) -> Result<Option<RuntimeSummary>> {
    RuntimeSummary::aggregate(
        interval,
        id,
        fragments.iter().map(|(record, row)| (record.record_id.as_deref(), *row)),
        limitations,
    )
}
