//! Register the portable runtime-variation finding with qualified native compilation context.

use crate::Finding;
use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};
use culprit_check_kit::Scan;
use culprit_checks::runtime_variation::ParameterSensitiveDiagnosis;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, Result, SnapshotBase, t};

pub(crate) use culprit_checks::runtime_variation::{MIN_TAIL_RUNS, runtime_variation_fix};

const ID: &str = "parameter-sensitive";

pub fn parameter_sensitive_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.parameter_sensitive.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|_| true),
        requires: vec![],
        description: t!("check.parameter_sensitive.info.description"),
    }
}
check!(
    ParameterSensitiveCheck: parameter_sensitive_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::ParameterSpread)],
);

pub(crate) fn bind<'a>(source: crate::ResolvedSnapshot<'a>, base: &'a SnapshotBase) -> ParameterSensitiveDiagnosis<'a> {
    let snapshot = source.wire();
    let roster = source.roster();
    ParameterSensitiveDiagnosis::bind(
        base,
        CheckId::parse(ID).expect("declared check ID"),
        crate::analysis::portable::application_queries(source, base),
        crate::analysis::support::query_handle_of,
        snapshot.setting("long_query_time").and_then(|setting| threshold_ms(&setting.value)),
        move |position| {
            let query = snapshot.queries().get(position).ok_or(culprit_model::EngineRefusal::InvalidSource)?;
            let Some(plan) = &query.plan else { return Ok(None) };
            roster.admit_value(plan).map_err(culprit_model::EngineRefusal::from)?;
            roster.require(&plan.engine)?;
            Ok(plan.facts().compiled_parameters.clone())
        },
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&bind(source, scan.base())])?
        .into_iter()
        .map(Finding::from)
        .collect())
}

fn threshold_ms(value: &str) -> Option<f64> {
    value
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|seconds| seconds.is_finite() && *seconds >= 0.0)
        .map(|seconds| seconds * 1000.0)
        .filter(|milliseconds| milliseconds.is_finite())
}

#[cfg(test)]
mod tests;
