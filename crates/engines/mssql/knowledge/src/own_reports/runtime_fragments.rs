//! Saved Query Store runtime-fragment report and wire projection.
use super::MssqlReport;
use crate::{
    facts::snapshot::{FactIn, RequestIn},
    query_store::{fragments::FragmentRead, runtime_fragments as owner},
};
use culprit_model::{Digest, Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error};
use culprit_mssql_portable::reports::{fragments::QueryRuntimeFragmentReport, page_reads::PageServerReadStatistics};
use culprit_protocol::{
    captured_snapshot::{CapturedReadRef, CapturedRecordReference, history::HistorySource},
    own_rows::HostRow,
    query_definitions::DefinitionSource,
    saved_report::{OwnCompanions, SavedQueryHistory},
    source_observation::CollectionSource,
};
use serde::Serialize;
use serde_json::{Value, json};

const DISPLAY_ROWS: usize = 5;

pub type CapturedQueryRuntimeFragmentReport = QueryRuntimeFragmentReport<CapturedRecordReference, CapturedReadRef>;

pub(super) fn saved<Source, Row>(
    history: &SavedQueryHistory<'_, '_, Source, PageServerReadStatistics>,
    _: &OwnCompanions<'_, FactIn<Row>, Source, RequestIn<Row>>,
) -> Result<MssqlReport>
where
    Source: HistorySource + DefinitionSource + CollectionSource,
    Row: HostRow<Source = Source>,
{
    let rows = history.rows.runtime()?;
    let read = FragmentRead {
        source: history.source.source_name().to_owned(),
        selected_rows: history.selected_rows,
        read_complete: history.read_complete,
        references_complete: history.reference_coverage.complete,
        read: Box::new(history.read.clone()),
        history_interval: history.source.history_scope().map(|scope| scope.history.interval.clone()),
        collected_from: history.collected_from.map(str::to_owned),
        collected_until: history.collected_until.map(str::to_owned),
    };
    let report = owner::render(read, rows.iter().map(|row| Ok((&row.reference, row.runtime))))?;
    Ok(MssqlReport::RuntimeFragments(Box::new(report)))
}

pub fn text(report: &CapturedQueryRuntimeFragmentReport) -> String {
    let mut out = crate::presentation::runtime_fragments(report);
    let window = report.history_interval.as_ref().map(|interval| (interval.from.as_str(), interval.until.as_str()));
    let collected = report.collected_from.as_deref().zip(report.collected_until.as_deref());
    crate::presentation::append_query_history_window(&mut out, window, collected);
    out
}

pub fn try_shown(report: &CapturedQueryRuntimeFragmentReport, _: SqlDisclosure) -> Result<Value> {
    public_json(report)
}

pub(super) fn local(report: &MssqlReport, _: Option<SqlDisclosure>) -> Result<Value> {
    let MssqlReport::RuntimeFragments(report) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    public_json(report)
}

pub fn public_json(report: &CapturedQueryRuntimeFragmentReport) -> Result<Value> {
    let window =
        report.history_interval.as_ref().map(|interval| json!({ "from": interval.from, "until": interval.until }));
    let entries = entries(&report.entries, report.read.as_deref(), |read, entry| {
        let entry_ref = reference(("runtime-fragment-v1", read, &entry.reference))?;
        Ok(json!({
            "reference": entry_ref,
            "informational": entry.reference.is_informational(),
            "executions": entry.executions,
            "first_execution_at": entry.first_execution_at,
            "last_execution_at": entry.last_execution_at,
            "metrics": entry.metrics,
            "page_server_reads": entry.page_server_reads,
            "page_server_explanation": entry.page_server_explanation,
        }))
    })?;
    Ok(json!({
        "title": report.title,
        "summary": report.summary,
        "source_state": report.source_state,
        "source_reason": report.source_reason,
        "read_complete": report.read_complete,
        "references_complete": report.references_complete,
        "selected_rows": report.selected_rows,
        "observed_rows": report.observed_rows,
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

pub(super) fn reference(identity: impl Serialize) -> Result<String> {
    Digest::json(&identity).map(Digest::into_string).map_err(|_| DeliveryProblem::Integrity.error())
}

pub(super) fn entries<T>(
    rows: &[T],
    read: Option<&CapturedReadRef>,
    value: impl Fn(&CapturedReadRef, &T) -> Result<Value>,
) -> Result<Vec<Value>> {
    rows.iter()
        .take(DISPLAY_ROWS)
        .map(|row| value(read.ok_or_else(|| DeliveryProblem::Integrity.error())?, row))
        .collect()
}
