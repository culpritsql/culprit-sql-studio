//! The collector pins the same consecutive predecessors that archive replay will accept.

use super::*;
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::{
    counter_history::{CounterHistory, HistoryBoundary},
    replication_pressure::{replication_history, replication_series},
};

/// What the earlier captures are for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Before {
    /// Subtract the measures of the same member.
    Measures,
    /// See whether a copy was already in trouble.
    Trouble,
}

/// The scope of the replication captures that belong together with this one. `None` for a capture of something else.
/// An engine says which of its captures hold the measures of a member, and those keep the member's scope. A database
/// without a known member, such as one in Azure SQL, has a series too.
pub(in crate::collector::synthesis::store::automatic) fn series(
    source: &CollectionDescription,
) -> Result<Option<String>> {
    let of_a_member = source.replication_trend_context().is_some();
    if !of_a_member && dataset(source) != Some(SnapshotDataset::Replication) {
        return Ok(None);
    }
    if let Some(context) = native(source) {
        return scope(&context);
    }
    if !source.partition.is_qualified_for(&source.target) {
        return Ok(None);
    }
    let key = ("synthesis-replication-series-v1", &source.source, &source.target, &source.partition);
    crate::collector::synthesis::synthesis_metadata_key(&key).map(Some)
}

pub(super) fn select(
    conn: &JournalRead<'_>,
    source: &CollectionDescription,
    capture: &DiagnosticCaptureRef,
    scope: &str,
    before: Before,
) -> Result<PointSelection> {
    let candidates = heads::select(conn, scope)?;
    selection::validate_scope(&candidates, scope)?;
    let earlier = || {
        let hints = candidates.iter().enumerate().filter(|(_, hint)| hint.capture != *capture);
        hints.map(|(index, hint)| (index, &hint.source))
    };
    let measures = replication_history(source, earlier())?;
    let history = match before {
        Before::Measures => measures,
        Before::Trouble => {
            let series = replication_series(source, earlier())?;
            let subtracts = source.replication_trend_context().is_some();
            CounterHistory { boundary: if subtracts { measures.boundary } else { series.boundary }, ..series }
        }
    };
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
