//! The collector pins the same consecutive predecessors that archive replay will accept.

use super::*;
use culprit_model::locate_error;
use culprit_protocol::{DiagnosticCaptureRef, NativeReadContext};
use culprit_protocol::{counter_history::HistoryBoundary, replication_pressure::replication_history};

pub(super) fn select(
    conn: &JournalRead<'_>,
    source: &CollectionDescription,
    capture: &DiagnosticCaptureRef,
    context: &NativeReadContext,
) -> Result<PointSelection> {
    let scope = scope(context)?.ok_or_else(|| locate_error!(integrity()))?;
    let candidates = heads::select(conn, &scope)?;
    selection::validate_scope(&candidates, &scope)?;
    let history = replication_history(
        source,
        candidates
            .iter()
            .enumerate()
            .filter(|(_, hint)| hint.capture != *capture)
            .map(|(index, hint)| (index, &hint.source)),
    )?;
    let issue = match history.boundary {
        Some(HistoryBoundary::AmbiguousClock) => Some(SynthesisContextIssue::AmbiguousPointContext),
        Some(HistoryBoundary::ChangedRole) => Some(SynthesisContextIssue::IndependentPointRole),
        Some(HistoryBoundary::UnqualifiedCapture) => Some(SynthesisContextIssue::UnqualifiedPointScope),
        Some(HistoryBoundary::OutsideWindow) => Some(SynthesisContextIssue::PointOutsideObservationWindow),
        None if history.preceding.is_empty() => Some(SynthesisContextIssue::PointNotRetainedNearObservation),
        None => None,
    };
    let hints = candidates
        .into_iter()
        .enumerate()
        .filter(|(index, _)| history.preceding.contains(index))
        .map(|(_, hint)| hint)
        .collect();
    Ok(PointSelection { hints, issues: issue.into_iter().collect() })
}
