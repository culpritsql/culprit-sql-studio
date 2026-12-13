//! Bind Query Store wait-fragment captures to the owner's pure interpreter.

use crate::{
    query_wait_report::{QueryWaitFragmentEntry, QueryWaitFragmentReport},
    telemetry::*,
};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::query_store::wait_fragments::{self as owner, WaitFragmentsPresentation};
use culprit_protocol::{
    TelemetryStream,
    wait_semantics::{WaitCaptureCoverage, WaitCaptureState},
};

pub fn explain_recorded(original: &RecordedQueryHistoryRead) -> Result<QueryWaitFragmentReport> {
    match original {
        RecordedQueryHistoryRead::Captured { read } => explain(read),
        RecordedQueryHistoryRead::Unavailable { reason } => Ok(unavailable(reason)),
    }
}

pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Option<QueryWaitFragmentReport>> {
    crate::facts::mssql::query_wait_fragments(snapshot).map(explain_recorded).transpose()
}

pub fn explain(read: &CapturedQueryHistoryRead) -> Result<QueryWaitFragmentReport> {
    if !read.is_valid() || read.stream() != Some(TelemetryStream::QueryWaits) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let selected = read
        .read
        .captured_rows(TelemetryStream::QueryWaits)
        .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let semantics = read.description.query_history().and_then(|history| history.waits.as_ref());
    let rows = read
        .rows
        .iter()
        .map(|row| {
            let wait = row.fragment.wait().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
            Ok((&row.reference, wait))
        })
        .collect::<Result<Vec<_>>>()?;
    let presentation = owner::render_entries(
        &rows,
        selected,
        read.read_complete,
        read.reference_coverage.complete,
        semantics.map(|semantics| (semantics.capture, semantics.coverage)),
    );
    Ok(into_report(
        read.description.source.clone(),
        Some(selected),
        rows.len() as u32,
        read.read_complete,
        semantics.map(|semantics| semantics.capture),
        semantics.map(|semantics| semantics.coverage),
        Some(read.reference_coverage.complete),
        Some(Box::new(read.read.clone())),
        Some(Box::new(read.description.clone())),
        Some(read.collected_from.clone()),
        Some(read.collected_until.clone()),
        presentation,
    ))
}

pub fn unavailable(reason: &culprit_model::i18n::Message) -> QueryWaitFragmentReport {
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
    capture: Option<WaitCaptureState>,
    interval_coverage: Option<WaitCaptureCoverage>,
    references_complete: Option<bool>,
    read: Option<Box<CapturedReadRef>>,
    description: Option<Box<CollectionDescription>>,
    collected_from: Option<String>,
    collected_until: Option<String>,
    presentation: WaitFragmentsPresentation<CapturedRecordReference>,
) -> QueryWaitFragmentReport {
    QueryWaitFragmentReport {
        source,
        source_state: presentation.source_state,
        source_reason: presentation.source_reason,
        title: presentation.title,
        summary: presentation.summary,
        limitations: presentation.limitations,
        selected_rows,
        observed_rows,
        read_complete,
        capture,
        interval_coverage,
        references_complete,
        presentation_limited: presentation.presentation_limited,
        read,
        description,
        collected_from,
        collected_until,
        entries: presentation
            .entries
            .into_iter()
            .map(|entry| QueryWaitFragmentEntry {
                reference: entry.reference,
                native: entry.native,
                category: entry.category,
                category_description: entry.category_description,
                outcome_description: entry.outcome_description,
                unit: entry.unit,
                metrics: entry.metrics,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests;
