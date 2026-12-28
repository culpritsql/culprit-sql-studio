//! Saved Query Store wait-fragment report and wire projection.
use super::{
    MssqlReport,
    runtime_fragments::{entries, reference},
};
use crate::{
    facts::snapshot::{FactIn, RequestIn},
    query_store::{
        fragments::FragmentRead,
        wait_fragments::{self as owner, QueryWaitFragmentReport},
    },
};
use culprit_model::{Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error};
use culprit_mssql_portable::reports::page_reads::PageServerReadStatistics;
use culprit_protocol::{
    captured_snapshot::{CapturedReadRef, CapturedRecordReference, history::HistorySource},
    own_rows::HostRow,
    query_definitions::DefinitionSource,
    saved_report::{OwnCompanions, SavedQueryHistory},
    source_observation::CollectionSource,
};
use serde_json::{Value, json};

pub type CapturedQueryWaitFragmentReport = QueryWaitFragmentReport<CapturedRecordReference, CapturedReadRef>;

pub(super) fn saved<Source, Row>(
    history: &SavedQueryHistory<'_, '_, Source, PageServerReadStatistics>,
    _: &OwnCompanions<'_, FactIn<Row>, Source, RequestIn<Row>>,
) -> Result<MssqlReport>
where
    Source: HistorySource + DefinitionSource + CollectionSource,
    Row: HostRow<Source = Source>,
{
    let rows = history.rows.waits()?;
    let scope = history.source.history_scope();
    let capture = history
        .wait_capture
        .or_else(|| scope.as_ref().and_then(|s| s.history.waits.as_ref()).map(|w| (w.capture, w.coverage)));
    let read = FragmentRead {
        source: history.source.source_name().to_owned(),
        selected_rows: history.selected_rows,
        read_complete: history.read_complete,
        references_complete: history.reference_coverage.complete,
        read: Box::new(history.read.clone()),
        history_interval: scope.map(|s| s.history.interval.clone()),
        collected_from: history.collected_from.map(str::to_owned),
        collected_until: history.collected_until.map(str::to_owned),
    };
    let report = owner::render(read, rows.iter().map(|row| Ok((&row.reference, row.wait))), capture)?;
    Ok(MssqlReport::QueryWaitFragments(Box::new(report)))
}

pub fn text(report: &CapturedQueryWaitFragmentReport) -> String {
    let mut out = crate::presentation::query_wait_fragments(report);
    let window = report.history_interval.as_ref().map(|interval| (interval.from.as_str(), interval.until.as_str()));
    let collected = report.collected_from.as_deref().zip(report.collected_until.as_deref());
    crate::presentation::append_query_history_window(&mut out, window, collected);
    out
}

pub fn try_shown(report: &CapturedQueryWaitFragmentReport, _: SqlDisclosure) -> Result<Value> {
    public_json(report)
}

pub(super) fn local(report: &MssqlReport, _: Option<SqlDisclosure>) -> Result<Value> {
    let MssqlReport::QueryWaitFragments(report) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    public_json(report)
}

pub fn public_json(report: &CapturedQueryWaitFragmentReport) -> Result<Value> {
    let window =
        report.history_interval.as_ref().map(|interval| json!({ "from": interval.from, "until": interval.until }));
    let entries = entries(&report.entries, report.read.as_deref(), |read, entry| {
        let entry_ref = reference(("query-wait-fragment-v1", read, &entry.reference))?;
        Ok(json!({
            "reference": entry_ref,
            "informational": entry.reference.is_informational(),
            "category": entry.category,
            "category_description": entry.category_description,
            "outcome_description": entry.outcome_description,
            "unit": entry.unit,
            "metrics": entry.metrics,
        }))
    })?;
    Ok(json!({
        "title": report.title,
        "summary": report.summary,
        "source_state": report.source_state,
        "source_reason": report.source_reason,
        "selected_rows": report.selected_rows,
        "observed_rows": report.observed_rows,
        "capture": report.capture,
        "interval_coverage": report.interval_coverage,
        "references_complete": report.references_complete,
        "read_complete": report.read_complete,
        "entries_available": report.observed_rows,
        "entries_presented": entries.len(),
        "entries_limited": report.presentation_limited || report.entries.len() > entries.len(),
        "entries": entries,
        "limitations": report.limitations,
        "history_window": window,
        "collected_from": report.collected_from,
        "collected_until": report.collected_until,
        "historical_context": true,
    }))
}
