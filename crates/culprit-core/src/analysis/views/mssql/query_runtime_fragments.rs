//! Bind Query Store runtime-fragment captures to the owner's pure interpreter.
use crate::{SnapshotDraft as Snapshot, query_runtime_report::*, telemetry::*};
use culprit_model::{Result, locate_error};
use culprit_mssql::query_store::runtime_fragments::{self as owner, RuntimeFragmentsPresentation};

// bridge(core-cut): removed by the Core re-export sweep
pub use owner::MAX_QUERY_RUNTIME_DETAIL_ENTRIES;

pub fn explain_recorded(original: &RecordedQueryHistoryRead) -> Result<QueryRuntimeFragmentReport> {
    match original {
        RecordedQueryHistoryRead::Captured { read } => explain(read),
        RecordedQueryHistoryRead::Unavailable { reason } => Ok(unavailable(reason)),
    }
}

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<QueryRuntimeFragmentReport>> {
    crate::facts::mssql::runtime_fragments(snapshot).map(explain_recorded).transpose()
}

pub fn explain(read: &CapturedQueryHistoryRead) -> Result<QueryRuntimeFragmentReport> {
    if !read.is_valid() || read.stream() != Some(TelemetryStream::QueryRuntime) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let selected = read
        .read
        .captured_rows(TelemetryStream::QueryRuntime)
        .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let rows = read
        .rows
        .iter()
        .map(|row| {
            let runtime = row.fragment.runtime().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
            Ok((&row.reference, runtime))
        })
        .collect::<Result<Vec<_>>>()?;
    let presentation = owner::render_entries(&rows, selected, read.read_complete, read.reference_coverage.complete)?;
    Ok(into_report(
        read.description.source.clone(),
        Some(selected),
        rows.len() as u32,
        read.read_complete,
        Some(read.reference_coverage.complete),
        Some(Box::new(read.read.clone())),
        Some(Box::new(read.description.clone())),
        Some(read.collected_from.clone()),
        Some(read.collected_until.clone()),
        presentation,
    ))
}

pub fn unavailable(reason: &crate::i18n::Message) -> QueryRuntimeFragmentReport {
    into_report(
        crate::source_id::QUERY_STORE.into(),
        None,
        0,
        false,
        None,
        None,
        None,
        None,
        None,
        owner::unavailable_presentation(reason),
    )
}

#[allow(clippy::too_many_arguments)]
fn into_report(
    source: String,
    selected_rows: Option<u32>,
    observed_rows: u32,
    read_complete: bool,
    references_complete: Option<bool>,
    read: Option<Box<CapturedReadRef>>,
    description: Option<Box<CollectionDescription>>,
    collected_from: Option<String>,
    collected_until: Option<String>,
    presentation: RuntimeFragmentsPresentation<CapturedRecordReference>,
) -> QueryRuntimeFragmentReport {
    QueryRuntimeFragmentReport {
        source,
        source_state: presentation.source_state,
        source_reason: presentation.source_reason,
        title: presentation.title,
        summary: presentation.summary,
        limitations: presentation.limitations,
        selected_rows,
        observed_rows,
        read_complete,
        references_complete,
        presentation_limited: presentation.presentation_limited,
        read,
        description,
        collected_from,
        collected_until,
        entries: presentation
            .entries
            .into_iter()
            .map(|entry| QueryRuntimeFragmentEntry {
                reference: entry.reference,
                native: entry.native,
                executions: entry.executions,
                first_execution_at: entry.first_execution_at,
                last_execution_at: entry.last_execution_at,
                metrics: entry.metrics,
                page_server_reads: entry.page_server_reads,
                page_server_explanation: entry.page_server_explanation,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests;
