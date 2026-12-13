//! The native merge owner composes the periods and the full retained workload exactly once.
use super::{
    CollectedWindowComparison, OriginalProjection, Part, PreparedPopulation, PublishedResourceWindow, Result,
    RetainedAccess, invalid, merge, selection,
};
use crate::evidence::NativeProjection;
use culprit_evidence::original_projection::window::comparison::{PeriodSelection, RULES_VERSION};
use culprit_model::{changes::CompareOptions, locate_error};

pub(super) fn prepare(
    mut parts: Vec<Part<'_>>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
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
        selection::qualified(first.original),
        &first.prepared.population,
        &mut comparison.gaps,
    )?
    else {
        return Ok((
            merge::prepare(parts.into_iter().map(|part| part.prepared), originals, observed, engine)?,
            comparison,
        ));
    };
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
    Ok((merge::prepare(populations, originals, observed, engine)?, comparison))
}

fn merge_parts(
    parts: Vec<Part<'_>>,
    observed: &PublishedResourceWindow,
    engine: RetainedAccess<'_>,
) -> Result<PreparedPopulation> {
    let originals = parts.iter().map(|part| part.original).collect::<Vec<_>>();
    merge::prepare(parts.into_iter().map(|part| part.prepared), &originals, observed, engine)
}
