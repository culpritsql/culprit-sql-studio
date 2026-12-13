//! The collector pins the same consecutive predecessors that archive replay will accept.

use super::*;
use culprit_model::locate_error;
use culprit_protocol::{DiagnosticCaptureRef, NativeReadContext};

pub(super) fn select(
    conn: &JournalRead<'_>,
    source: &CollectionDescription,
    capture: &DiagnosticCaptureRef,
    context: &NativeReadContext,
) -> Result<PointSelection> {
    let scope = scope(context)?.ok_or_else(|| locate_error!(integrity()))?;
    let candidates = heads::select(conn, &scope)?;
    selection::validate_scope(&candidates, &scope)?;
    let history = ReplicationHistory::select(
        source,
        candidates
            .iter()
            .enumerate()
            .filter(|(_, hint)| hint.capture != *capture)
            .map(|(index, hint)| (index, &hint.source)),
    )?;
    let issue = match history.boundary {
        Some(ReplicationHistoryBoundary::AmbiguousClock) => Some(SynthesisContextIssue::AmbiguousPointContext),
        Some(ReplicationHistoryBoundary::ChangedRole) => Some(SynthesisContextIssue::IndependentPointRole),
        Some(ReplicationHistoryBoundary::UnqualifiedCapture) => Some(SynthesisContextIssue::UnqualifiedPointScope),
        Some(ReplicationHistoryBoundary::OutsideWindow) => Some(SynthesisContextIssue::PointOutsideObservationWindow),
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
