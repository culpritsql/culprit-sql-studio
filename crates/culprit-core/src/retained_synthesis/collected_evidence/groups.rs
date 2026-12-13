use super::{Result, invalid, limit, validation};
use crate::evidence::NativeProjection;
use crate::{PlanHistory, PlanVariant, QueryStat, telemetry::*};
use culprit_evidence::original_projection::{OriginalProjection, waits::WaitProjection};
use culprit_model::derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation, CollectedQueryPopulation};
use culprit_model::{
    derived_diagnosis::CollectedQueryInput,
    locate_error,
    workload::{PlanHistoryKind, Spread},
};
use culprit_model::{
    derived_diagnosis::runtime::{CapturedTotals, RuntimeSummary, runtime_temporary_space},
    native_counters::exact_count,
};
use culprit_model::{
    plan::DefinitionPayload,
    runtime_measurement::{NativeMeasurementKey, RuntimeMetricKey, StatementReferences},
    workload::StatementOrigin,
};
use culprit_mssql::query_store::page_server_reads::PageServerReadSummary;
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::TelemetryStream;
use std::collections::{BTreeMap, BTreeSet};

/// Unresolved original references or missing runtime withhold the denominator. If original references closed but
/// a definition body was not retrieved, keep its known cost so the remaining queries cannot claim the whole.
pub(super) fn captured_totals(
    capture: &dyn OriginalProjection<NativeProjection>,
    definitions: &validation::Definitions<'_>,
    rows: &super::populations::NativeRows<'_>,
) -> Result<Option<CapturedTotals>> {
    if capture.gaps().iter().any(|gap| gap.stream.is_none_or(|stream| stream == TelemetryStream::QueryRuntime)) {
        return Ok(None);
    }
    let interval = &capture.source().query_history().ok_or_else(|| locate_error!(invalid()))?.interval;
    CapturedTotals::from_measurements(interval, rows.runtime.iter().map(|(_, row)| *row), |references| {
        Ok(definitions.join(references)?.query.map(|query| query.origin))
    })
}

struct NativeGroup<'a> {
    rows: Vec<(&'a ExportedRecord, &'a RuntimeMeasurement)>,
    query: &'a QueryDefinition,
    plan: Option<&'a PlanDefinition>,
    references: StatementReferences,
}

#[derive(PartialEq, Eq)]
enum QueryInclusion {
    Application,
    Unresolved,
    Excluded,
}

/// With original reference closure established, unknown origin or an unread definition body retains measured cost.
/// Only proven non-application origin excludes a statement from application analysis and its totals.
fn inclusion(query: Option<&QueryDefinition>) -> QueryInclusion {
    match query.map(|query| query.origin) {
        Some(StatementOrigin::Application) => QueryInclusion::Application,
        Some(origin) if origin.excludes_application_work() => QueryInclusion::Excluded,
        _ => QueryInclusion::Unresolved,
    }
}

pub(super) fn project(
    capture: &dyn OriginalProjection<NativeProjection>,
    definitions: &validation::Definitions<'_>,
    population: &CollectedQueryPopulation,
    rows: &super::populations::NativeRows<'_>,
    engine: super::RetainedAccess<'_>,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> Result<(Vec<QueryStat>, Vec<CollectedQueryInput>, bool)> {
    let mut groups = BTreeMap::<String, BTreeMap<String, NativeGroup<'_>>>::new();
    let mut partial = !capture.is_read_complete();
    for &(record, runtime) in &rows.runtime {
        let joined = definitions.join(&runtime.key.references)?;
        let Some(query) = joined.query else {
            omit(record, CollectedAnalysisLimit::MissingQueryDefinition, limitations, &mut partial);
            continue;
        };
        match inclusion(Some(query)) {
            QueryInclusion::Application => (),
            QueryInclusion::Unresolved => {
                omit(record, CollectedAnalysisLimit::UnknownStatementOrigin, limitations, &mut partial);
                continue;
            }
            QueryInclusion::Excluded => continue,
        }
        if !query.sql.is_available() {
            omit(record, CollectedAnalysisLimit::QueryTextUnavailable, limitations, &mut partial);
            continue;
        }
        if runtime.key.references.plan.is_some() && joined.plan.is_none() {
            limitations.push(limit(record.record_id.clone(), CollectedAnalysisLimit::MissingPlanDefinition));
        }
        let key = group_key(capture, &runtime.key, population)?;
        groups
            .entry(key)
            .or_default()
            .entry(plan_key(capture, &runtime.key.references)?)
            .or_insert_with(|| NativeGroup {
                rows: vec![],
                query,
                plan: joined.plan,
                references: runtime.key.references.clone(),
            })
            .rows
            .push((record, runtime));
    }
    let mut queries = BTreeMap::new();
    let mut inputs = vec![];
    let mut runtime_plans = BTreeSet::new();
    for (id, plans) in groups {
        let groups = plans.values().collect::<Vec<_>>();
        match query(capture, &id, &groups, engine, limitations)? {
            Some(query) => {
                inputs.push(CollectedQueryInput {
                    query_id: id.clone(),
                    references: common_references(&groups)?,
                    measurements: groups.iter().flat_map(|group| &group.rows).map(|(_, row)| row.key.clone()).collect(),
                });
                for (plan, group) in &plans {
                    if group.rows.iter().any(|(_, row)| exact_count(&row.executions).is_some_and(|count| count > 0)) {
                        runtime_plans.insert((id.clone(), plan.clone()));
                    }
                }
                queries.insert(id, query);
            }
            None => partial = true,
        }
    }
    let mut native_waits = BTreeMap::<String, Vec<_>>::new();
    let mut wait_joins_complete = true;
    for &(record, wait) in &rows.waits {
        if inclusion(definitions.join(&wait.key.references)?.query) == QueryInclusion::Excluded {
            continue;
        }
        let key = group_key(capture, &wait.key, population)?;
        if !runtime_plans.contains(&(key.clone(), plan_key(capture, &wait.key.references)?)) {
            limitations.push(limit(record.record_id.clone(), CollectedAnalysisLimit::WaitWithoutRuntime));
            wait_joins_complete = false;
            partial = true;
            continue;
        }
        native_waits.entry(key).or_default().push((record, wait));
    }
    let semantics = capture.source().query_history().and_then(|history| history.waits.as_ref());
    let waits = WaitProjection::new(capture, semantics, wait_joins_complete, limitations);
    for (id, query) in &mut queries {
        partial |= waits.apply(query, native_waits.get(id).map(Vec::as_slice).unwrap_or_default(), limitations);
    }
    Ok((queries.into_values().collect(), inputs, partial))
}

fn group_key(
    capture: &dyn OriginalProjection<NativeProjection>,
    key: &NativeMeasurementKey,
    population: &CollectedQueryPopulation,
) -> Result<String> {
    let interval = &capture.source().query_history().ok_or_else(|| locate_error!(invalid()))?.interval;
    match &key.cohort {
        Some(cohort) => capture
            .source()
            .scoped_id("collected-query-cohort-v2", &(interval, population, &key.references.query, cohort)),
        None => capture
            .source()
            .scoped_id("collected-query-group-v3", &(interval, population, &key.references, &key.native.qualifiers)),
    }
}

fn plan_key(capture: &dyn OriginalProjection<NativeProjection>, references: &StatementReferences) -> Result<String> {
    capture.source().scoped_id("collected-runtime-plan-v1", references)
}

fn common_references(groups: &[&NativeGroup<'_>]) -> Result<StatementReferences> {
    let Some(first) = groups.first() else { return Err(locate_error!(invalid())) };
    if groups.iter().any(|group| group.references.query != first.references.query) {
        return Err(locate_error!(invalid()));
    }
    Ok(StatementReferences {
        query: first.references.query.clone(),
        plan: (groups.len() == 1).then(|| first.references.plan.clone()).flatten(),
    })
}

type RuntimeRow<'a> = (&'a ExportedRecord, &'a RuntimeMeasurement);

fn page_server_summary(
    group: &NativeGroup<'_>,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> Option<Box<PageServerReadSummary>> {
    if !group.rows.iter().any(|(_, row)| row.page_server_reads.is_some()) {
        return None;
    }
    // Native fragment statistics survive an exact one-row plan binding. The generic workload aggregator has
    // no established policy for choosing a last execution or combining native page-server distributions.
    let [(record, row)] = group.rows.as_slice() else {
        limitations.push(limit(
            group.rows.first().and_then(|(record, _)| record.record_id.clone()),
            CollectedAnalysisLimit::MetricNotProjected,
        ));
        return None;
    };
    let summary = PageServerReadSummary::NativeFragment {
        native: Some(row.key.native.clone()),
        executions: row.executions.clone(),
        statistics: row.page_server_reads.clone()?,
    };
    if !summary.is_valid() {
        limitations.push(limit(record.record_id.clone(), CollectedAnalysisLimit::MetricNotProjected));
        return None;
    }
    Some(Box::new(summary))
}

fn query(
    capture: &dyn OriginalProjection<NativeProjection>,
    id: &str,
    groups: &[&NativeGroup<'_>],
    engine: super::RetainedAccess<'_>,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> Result<Option<QueryStat>> {
    let Some(first) = groups.first() else { return Err(locate_error!(invalid())) };
    let fragments = groups.iter().flat_map(|group| group.rows.iter().copied()).collect::<Vec<_>>();
    let Some(total) = aggregate(capture, id, &fragments, limitations)? else { return Ok(None) };
    let mut variants = Vec::new();
    let mut captured: Option<(f64, String, Option<Plan>)> = None;
    for group in groups {
        let Some(definition) = group.plan else { continue };
        let Some(part) = aggregate(capture, &definition.id, &group.rows, limitations)? else { continue };
        let parsed = plan(Some(definition), engine, limitations)?;
        let Some((executions, total_time_ms, mean_time_ms)) = part.stats.known_runtime() else { continue };
        variants.push(PlanVariant {
            native_identity: Some(definition.identity.clone()),
            id: definition.id.clone(),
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
            page_server_reads: page_server_summary(group, limitations),
        });
        if captured
            .as_ref()
            .is_none_or(|(time, id, _)| total_time_ms > *time || total_time_ms == *time && definition.id < *id)
        {
            captured = Some((total_time_ms, definition.id.clone(), parsed));
        }
    }
    variants
        .sort_by(|left, right| right.total_time_ms.total_cmp(&left.total_time_ms).then_with(|| left.id.cmp(&right.id)));
    let (plan_id, plan) = captured.map(|(_, id, plan)| (Some(id), plan)).unwrap_or_default();
    let history = (!variants.is_empty()).then(|| PlanHistory {
        source: culprit_model::LocalizedText::raw(capture.source().source.clone()),
        kind: PlanHistoryKind::Workload,
        note: culprit_model::LocalizedText::new(culprit_model::message!("engine.collected_analysis.plan_population")),
        captured_plan_id: plan_id.clone(),
        captured_plan: None,
    });
    let DefinitionPayload::Available { text, .. } = &first.query.sql else { return Err(locate_error!(invalid())) };
    let temporary_work = runtime_temporary_space(fragments.iter().map(|(_, row)| *row), &capture.source().source);
    if temporary_work.is_none()
        && fragments.iter().any(|(_, row)| row.metric(&RuntimeMetricKey::TemporaryStorage).is_some())
    {
        limitations.push(limit(Some(id.into()), CollectedAnalysisLimit::MetricNotProjected));
    }
    let native_plan_identity = plan
        .as_ref()
        .and_then(|_| {
            groups.iter().filter_map(|group| group.plan).find(|definition| Some(&definition.id) == plan_id.as_ref())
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
        variant_family: first.query.variant_family.clone(),
        requests: None,
        resolved_write_target: None,
    }))
}

fn aggregate(
    capture: &dyn OriginalProjection<NativeProjection>,
    id: &str,
    fragments: &[RuntimeRow<'_>],
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> Result<Option<RuntimeSummary>> {
    let interval = &capture.source().query_history().ok_or_else(|| locate_error!(invalid()))?.interval;
    RuntimeSummary::aggregate(
        interval,
        id,
        fragments.iter().map(|(record, row)| (record.record_id.as_deref(), *row)),
        limitations,
    )
}

pub(super) fn plan(
    definition: Option<&PlanDefinition>,
    engine: super::RetainedAccess<'_>,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> Result<Option<Plan>> {
    let Some(definition) = definition else { return Ok(None) };
    if let DefinitionPayload::Available { text, .. } = &definition.plan
        && let Some(mut plan) = engine.parse(text)?
    {
        plan.facts_mut().constants_redacted = true;
        return Ok(Some(plan));
    }
    limitations.push(limit(Some(definition.id.clone()), CollectedAnalysisLimit::PlanUnavailable));
    Ok(None)
}

fn omit(
    row: &ExportedRecord,
    reason: CollectedAnalysisLimit,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
    partial: &mut bool,
) {
    limitations.push(limit(row.record_id.clone(), reason));
    *partial = true;
}
