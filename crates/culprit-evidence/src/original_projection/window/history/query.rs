//! Project qualified application measurements. A missing plan cannot be reconstructed
//! from another variant, and the engine owns interpretation of remote-page evidence.
use super::{
    Limit, Limitation, LimitedPart, NativeGroup, NativePlanFacts, Plan, PlanVariant, PlanWire, QueryStat,
    ReadProjection, Result, RuntimePageStatistics, RuntimeRow, TelemetryInterval, invalid, locate_error,
};
use crate::original_projection::window::NativeQuery;
use culprit_model::{
    derived_diagnosis::runtime::{MeasurementRules, RuntimeSummary, runtime_temporary_space},
    plan::DefinitionPayload,
    runtime_measurement::RuntimeMetricKey,
    workload::Spread,
};
use culprit_protocol::query_definitions::PlanDefinition;

impl Plan<'_> {
    pub(in super::super) fn parse<F: NativePlanFacts>(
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
        limitations.push(Limitation::new(Some(LimitedPart::Plan(self.id.to_owned())), Limit::PlanUnavailable));
        Ok(None)
    }
}

/// The plan of a definition, with its values hidden. What it lacks is a limitation.
pub fn read_plan<F: NativePlanFacts>(
    definition: &PlanDefinition,
    parse: impl Fn(&str) -> Result<Option<PlanWire<F>>>,
    limitations: &mut Vec<Limitation>,
) -> Result<Option<PlanWire<F>>> {
    Plan::from(definition).parse(parse, limitations)
}

pub(super) fn project<Row, Pages: RuntimePageStatistics, F: NativePlanFacts, C, R, W>(
    source: &str,
    interval: &TelemetryInterval,
    id: &str,
    groups: &[&NativeGroup<'_, Row, Pages>],
    parse: impl Fn(&str) -> Result<Option<PlanWire<F>>>,
    reads: &ReadProjection<Row, Pages, R>,
    limitations: &mut Vec<Limitation>,
) -> Result<Option<NativeQuery<F, C, R, W>>> {
    let Some(first) = groups.first() else { return Err(locate_error!(invalid())) };
    let fragments = groups.iter().flat_map(|group| group.rows.iter().copied()).collect::<Vec<_>>();
    let Some(total) = aggregate(interval, id, &fragments, reads.rules, limitations)? else { return Ok(None) };
    let mut variants = Vec::new();
    let mut captured: Option<(f64, String, Option<PlanWire<F>>)> = None;
    for group in groups {
        let Some(definition) = group.plan else { continue };
        let Some(part) = aggregate(interval, definition.id, &group.rows, reads.rules, limitations)? else { continue };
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
            is_forced: forced(&group.rows),
            min_time_ms: part.stats.min_ms,
            max_time_ms: part.stats.max_ms,
            stddev_time_ms: part.stddev,
            compiled: parsed.as_ref().and_then(|plan| plan.facts().compiled_parameters.clone()),
            cpu_time_ms: part.cpu,
            logical_reads: part.logical_reads,
            page_server_reads: (reads.remote)(&group.rows, limitations),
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
    let history = super::plan_history(source, plan_id.as_deref());
    let text = first.query.sql.shown_text().ok_or_else(|| locate_error!(invalid()))?.into_owned();
    let temporary_work = runtime_temporary_space(fragments.iter().map(|(_, row)| *row), source);
    if temporary_work.is_none()
        && fragments.iter().any(|(_, row)| row.metric(&RuntimeMetricKey::TemporaryStorage).is_some())
    {
        limitations.push(Limitation::new(Some(LimitedPart::Query(id.into())), Limit::MetricNotProjected));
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
        text_is_cut: first.query.sql.is_cut(),
        native_identity: Some(first.query.identity.clone()),
        native_plan_identity,
        statement: None,
        id: id.into(),
        text,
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
        logical_reads: total.logical_reads,
        physical_reads: total.physical_reads,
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
        variant_family: first.query.variant_family.clone(),
        requests: None,
        resolved_write_target: None,
    }))
}

/// Whether the plan of these rows was forced while they were counted. If one of them doesn't say it, nobody knows.
fn forced<Row, Pages>(rows: &[RuntimeRow<'_, Row, Pages>]) -> Option<bool> {
    rows.iter().map(|(_, row)| row.is_forced).reduce(|one, other| Some(one? | other?)).flatten()
}

fn aggregate<Row, Pages>(
    interval: &TelemetryInterval,
    id: &str,
    fragments: &[RuntimeRow<'_, Row, Pages>],
    rules: MeasurementRules,
    limitations: &mut Vec<Limitation>,
) -> Result<Option<RuntimeSummary>> {
    RuntimeSummary::aggregate(
        interval,
        id,
        fragments.iter().map(|(record, row)| (record.record_id.as_deref(), *row)),
        rules,
        limitations,
    )
}
