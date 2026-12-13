//! The native merge owner composes the periods and the full retained workload exactly once.
use super::{
    CollectedWindowComparison, Part, PreparedPopulation, PublishedResourceWindow, Result, RetainedAccess, history,
    invalid, validation,
};
use crate::telemetry::TelemetryRecord;
use culprit_evidence::original_projection::window::{
    comparison::{PeriodSelection, RULES_VERSION},
    merge::WindowRuntime,
};
use culprit_model::{changes::CompareOptions, locate_error};
use culprit_mssql::query_store::page_server_reads::PageServerReadStatistics;

pub(super) fn prepare(
    mut parts: Vec<Part<'_>>,
    observed: &PublishedResourceWindow,
    engine: RetainedAccess<'_>,
    check: &dyn Fn() -> Result<()>,
) -> Result<(PreparedPopulation, CollectedWindowComparison)> {
    let first = parts.first().ok_or_else(|| locate_error!(invalid()))?;
    let mut comparison = CollectedWindowComparison {
        rules_version: RULES_VERSION.into(),
        baseline_inputs: vec![],
        recent_inputs: vec![],
        changes: None,
        gaps: vec![],
    };
    let Some(periods) = PeriodSelection::select(
        parts.iter().map(|part| &part.input),
        observed,
        first.source.qualified(),
        &first.prepared.population,
        &mut comparison.gaps,
    )?
    else {
        return Ok((merge_parts(parts, observed, engine)?, comparison));
    };
    let native = window_runtime(&parts)?;
    let recent_parts = parts.split_off(periods.recent);
    let baseline_parts = parts.split_off(periods.baseline);
    comparison.baseline_inputs = baseline_parts.iter().map(|part| part.input.original.clone()).collect();
    comparison.recent_inputs = recent_parts.iter().map(|part| part.input.original.clone()).collect();
    check()?;
    let before = merge_parts(baseline_parts, &periods.before, engine)?;
    let after = merge_parts(recent_parts, &periods.after, engine)?;
    comparison.changes = periods
        .measurements(&before, &after, &mut comparison.gaps)?
        .map(|data| crate::changes::compare_in("", engine.owner(), data, &CompareOptions::default()));
    let mut populations = Vec::new();
    if !parts.is_empty() {
        let prior = PublishedResourceWindow { from: observed.from.clone(), until: periods.before.from.clone() };
        populations.push(merge_parts(parts, &prior, engine)?);
    }
    populations.extend([before, after]);
    check()?;
    Ok((native.merge(populations, observed, |text| engine.parse(text))?, comparison))
}

fn merge_parts(
    parts: Vec<Part<'_>>,
    observed: &PublishedResourceWindow,
    engine: RetainedAccess<'_>,
) -> Result<PreparedPopulation> {
    let native = window_runtime(&parts)?;
    native.merge(parts.into_iter().map(|part| part.prepared), observed, |text| engine.parse(text))
}

fn window_runtime<'a>(parts: &[Part<'a>]) -> Result<WindowRuntime<'a, PageServerReadStatistics>> {
    let first = parts.first().ok_or_else(|| locate_error!(invalid()))?;
    let mut runtime = WindowRuntime::new(first.source, first.prepared.population.clone());
    for part in parts {
        let records = part.original.records();
        let rows = records.iter().filter_map(|row| match &row.row().record {
            TelemetryRecord::QueryRuntime(row) => Some(row),
            _ => None,
        });
        let definitions = validation::Definitions::new(part.original)?;
        runtime = runtime
            .include(&part.input, rows, |references| Ok(definitions.join(references)?.plan.map(history::plan)))?;
    }
    Ok(runtime)
}
