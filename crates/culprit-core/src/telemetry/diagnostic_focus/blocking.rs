//! A current lock closure may explain its exact original request; it never proves historical recovery.
use super::{DiagnosticCheckpoint, DiagnosticFocusUpdate, focused_checkpoint, invalid};
use crate::telemetry::{
    ActivityFrameEvidence, ActivityFrameRow, ActivityObservation, CollectionDescription, DiagnosticActivityRow,
    DiagnosticEpisode, DiagnosticInvestigationIntent, DiagnosticReport,
};
use culprit_model::error::Result;
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_protocol::{DiagnosticAnalysisStatus, collector_fleet::DiagnosticAnalysisIssue};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};
use std::collections::BTreeSet;

pub fn analyze_diagnostic_blocking(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticActivityRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let Some((_, result)) = source.observation.focused_blocking_result() else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    let borrowed = rows
        .iter()
        .map(|row| {
            row.verify(source, input)?;
            Ok(ActivityFrameRow { observation: row.observation, reference: Some(row.reference) })
        })
        .collect::<Result<Vec<_>>>()?;
    let frame = ActivityFrameEvidence::new(source, &borrowed, true)?;
    if !frame.accepts_focused_blocking(result) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    checkpoint.apply(
        [&result.focus.parent],
        |before| before.analysis.needs_work() && before.matches_blocking_focus(&result.focus),
        |next| {
            if result.binding == FocusedRequestBinding::Matched
                && result.membership == FocusedRequestMembership::Observed
                && let Some(waiter) = frame.row(&result.focus.original.key).and_then(|row| row.reference)
            {
                next.report = Some(DiagnosticReport::Blocking {
                    observation: waiter.clone(),
                    participants: rows
                        .iter()
                        .filter(|row| row.reference != waiter)
                        .map(|row| row.reference.clone())
                        .collect(),
                });
                let explained = frame.has_complete_owner_context(result);
                next.analysis =
                    if explained { DiagnosticAnalysisStatus::Analyzed } else { DiagnosticAnalysisStatus::Partial };
                next.issue = (!explained).then_some(if result.closure.is_limited() {
                    DiagnosticAnalysisIssue::BudgetExhausted
                } else {
                    DiagnosticAnalysisIssue::EvidenceUnavailable
                });
            } else {
                next.analysis = DiagnosticAnalysisStatus::Partial;
                next.issue = Some(match result.binding {
                    FocusedRequestBinding::ParticipantMissing | FocusedRequestBinding::ParticipantChanged => {
                        DiagnosticAnalysisIssue::NativeContextGone
                    }
                    _ => DiagnosticAnalysisIssue::EvidenceUnavailable,
                });
            }
            // All rows describe this later bounded read. Disappearance/reuse at its final guard cannot resolve
            // the original incident, and an unqualified original is never upgraded by current native authority.
            Ok(())
        },
    )
}

impl DiagnosticReport {
    /// The caller authenticates storage once, then the same source-owned closure predicate checks every row.
    pub fn matches_blocking_input<'a>(
        &self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a ActivityObservation)>,
    ) -> bool {
        let Self::Blocking { observation, .. } = self else { return false };
        let Some((_, result)) = source.observation.focused_blocking_result() else { return false };
        let rows = rows
            .into_iter()
            .map(|(reference, observation)| ActivityFrameRow { observation, reference: Some(reference) })
            .collect::<Vec<_>>();
        let Ok(frame) = ActivityFrameEvidence::new(source, &rows, true) else { return false };
        result.binding == FocusedRequestBinding::Matched
            && frame.accepts_focused_blocking(result)
            && episode.matches_blocking_focus(&result.focus)
            && (episode.analysis != DiagnosticAnalysisStatus::Analyzed || frame.has_complete_owner_context(result))
            && frame.row(&result.focus.original.key).and_then(|row| row.reference) == Some(observation)
            && self.references().map(DiagnosticEvidenceRef::key).collect::<Result<BTreeSet<_>>>().ok()
                == rows
                    .iter()
                    .filter_map(|row| row.reference)
                    .map(DiagnosticEvidenceRef::key)
                    .collect::<Result<BTreeSet<_>>>()
                    .ok()
    }
}
