//! The shared report owns interpretation; MCP bounds presentation and withholds private native identities.
use super::reference;
use culprit_core::{
    Report, StatementWorkEntry, StatementWorkReport, collected_resource_analysis::CollectedResourceAnalysis,
};
use culprit_model::{coverage::StateSourceCoverage, error::Result, error_detail::DeliveryProblem, time::ResetMarker};
use serde_json::{Value, json};

const ENTRY_LIMIT: usize = 5;

pub(super) fn attach(response: &mut Value, report: &Report) -> Result<()> {
    let read = match crate::presentation::waits::statement_work(report) {
        Ok(Some(read)) => read,
        Ok(None) => return Ok(()),
        Err(reason) => {
            response["statement_work_unavailable"] = json!(reason);
            return Ok(());
        }
    };
    response["statement_work"] =
        value(read.view, &read.original.coverage, read.original.observations.len(), &report.snapshot.id)?;
    Ok(())
}

pub fn collected(analysis: &CollectedResourceAnalysis<StatementWorkReport>) -> Result<Value> {
    let context = &analysis.context;
    let coverage = coverage(&context.source)?;
    let report = value(&analysis.report, coverage, context.records.len(), &context.range_id)?;
    Ok(super::collected_section(context, report))
}

pub fn captured(analysis: &crate::LocalSnapshotAnalysis, report: &StatementWorkReport) -> Result<Value> {
    let read = analysis.original().read();
    let coverage = coverage(&read.description)?;
    let acquisition = read.origin.capture.key()?;
    value(report, coverage, read.observations.len(), &acquisition)
}

fn coverage(description: &culprit_core::telemetry::CollectionDescription) -> Result<&StateSourceCoverage> {
    description
        .observation
        .snapshot()
        .and_then(|frame| match frame.sources.as_slice() {
            [coverage] => Some(coverage),
            _ => None,
        })
        .ok_or_else(|| DeliveryProblem::Integrity.error())
}

fn value(
    explained: &StatementWorkReport,
    coverage: &StateSourceCoverage,
    observations: usize,
    acquisition_id: &str,
) -> Result<Value> {
    Ok(json!({
        "title": explained.title, "summary": explained.summary,
        "source_reference": reference(("statement-counter-source-v1", &explained.source))?,
        "source_state": explained.source_state, "source_reason": explained.source_reason,
        "source_error_code": coverage.error_code, "collection_stopped": coverage.stopped,
        "complete_scope": coverage.complete_scope,
        "database": explained.context.as_deref().and_then(|context| context.target.database()).map(|database| &database.database),
        "read_bounds": explained.context.as_deref().map(|context| json!({
            "observed_from": context.observed_from, "observed_until": context.observed_until,
        })),
        "native_rows": coverage.records, "observed_rows": observations,
        "entries_retained": explained.entries.len(), "entries_presented": explained.entries.len().min(ENTRY_LIMIT),
        "entries_limited": explained.entries.len() > ENTRY_LIMIT,
        "entries": explained.entries.iter().take(ENTRY_LIMIT).map(|entry| point(acquisition_id, entry)).collect::<Result<Vec<_>>>()?,
        "limitations": explained.limitations,
    }))
}

fn point(snapshot_id: &str, entry: &StatementWorkEntry) -> Result<Value> {
    Ok(json!({
        "reference": reference(("statement-counter-point-v1", (snapshot_id, &entry.source, &entry.observation_key)))?,
        "scope": entry.scope, "observed_at": entry.observed_at, "reset": reset(&entry.reset)?,
        "outcomes": entry.outcomes, "outcome_metrics": entry.outcome_metrics, "work": entry.work,
    }))
}

fn reset(reset: &ResetMarker) -> Result<Value> {
    Ok(match reset {
        ResetMarker::Unknown => json!({ "kind": "unknown" }),
        ResetMarker::At(at) => json!({ "kind": "at", "value": at }),
        ResetMarker::Generation(generation) => json!({ "kind": "generation",
            "reference": reference(("statement-counter-reset-v1", generation))? }),
    })
}

#[cfg(test)]
mod tests;
