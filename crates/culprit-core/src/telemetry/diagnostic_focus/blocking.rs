//! A current lock closure may explain its exact original request; it never proves historical recovery.
use super::{DiagnosticCheckpoint, DiagnosticFocusUpdate, focused_checkpoint, invalid};
use crate::telemetry::{
    ActivityFrameEvidence, ActivityObservation, CollectionDescription, DiagnosticActivityRow, DiagnosticEpisode,
    DiagnosticInvestigationIntent, DiagnosticReport,
};
use culprit_checks::blocking::EarlierRead;
use culprit_model::error::Result;
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_protocol::diagnostic_revision::FocusResult;
use culprit_protocol::{DiagnosticAnalysisStatus, collector_fleet::DiagnosticAnalysisIssue};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeRecordIdentity};

pub fn analyze_diagnostic_blocking(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticActivityRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let Some((read, result)) = source.observation.focused_blocking_result() else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    let frame =
        ActivityFrameEvidence::from_capture(source, input, rows.iter().map(|row| (row.reference, row.observation)))?;
    if !frame.accepts_focused_blocking(result) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let mut update = checkpoint.apply(
        [&result.focus.parent],
        |before| before.analysis.needs_work() && before.matches_blocking_focus(&result.focus),
        |_| {
            let known = result.answers.iter().any(|answer| answer.is_known());
            let found = |found: FocusResult<DiagnosticReport>| {
                if known { found.with_statements(input.clone()) } else { found }
            };
            if result.binding == FocusedRequestBinding::Matched
                && result.membership == FocusedRequestMembership::Observed
                && let Some(waiter) = frame.row(&result.focus.original.key).and_then(|row| row.reference)
            {
                let report = DiagnosticReport::Blocking {
                    observation: waiter.clone(),
                    participants: rows
                        .iter()
                        .filter(|row| row.reference != waiter)
                        .map(|row| row.reference.clone())
                        .collect(),
                };
                if frame.has_complete_owner_context(result) {
                    return Ok(found(FocusResult::analyzed(report)));
                }
                let issue = if result.closure.is_limited() {
                    DiagnosticAnalysisIssue::BudgetExhausted
                } else {
                    DiagnosticAnalysisIssue::EvidenceUnavailable
                };
                return Ok(found(FocusResult::partial(Some(report), issue)));
            }
            Ok(if known {
                found(FocusResult::partial(None, DiagnosticAnalysisIssue::OnlyStatements))
            } else {
                FocusResult::missing_detail(result.binding)
            })
        },
    )?;
    if let Some(watch) = update.checkpoint.watch.as_mut() {
        EarlierRead { result, read_at: &read.observed_until, capture: input }.remember_in(watch)?;
    }
    Ok(update)
}

impl DiagnosticEpisode {
    /// The caller authenticates storage once, then the same source-owned closure predicate checks every row.
    pub fn matches_blocking_input<'a>(
        &self,
        source: &'a CollectionDescription,
        rows: impl ExactSizeIterator<Item = (&'a DiagnosticEvidenceRef, &'a ActivityObservation)> + Clone,
    ) -> bool {
        let Some(report @ DiagnosticReport::Blocking { observation, participants }) = self.report.as_ref() else {
            return false;
        };
        if !report.is_valid() || participants.len() + 1 != rows.len() {
            return false;
        }
        let Some((_, result)) = source.observation.focused_blocking_result() else { return false };
        let Ok(frame) = ActivityFrameEvidence::from_capture(source, &observation.capture_ref(), rows) else {
            return false;
        };
        result.binding == FocusedRequestBinding::Matched
            && frame.accepts_focused_blocking(result)
            && self.matches_blocking_focus(&result.focus)
            && (self.analysis != DiagnosticAnalysisStatus::Analyzed || frame.has_complete_owner_context(result))
            && frame.row(&result.focus.original.key).and_then(|row| row.reference) == Some(observation)
            && participants.iter().all(|peer| {
                matches!(&peer.native_key, NativeRecordIdentity::Activity(key)
                if frame.references().get(key).copied() == Some(peer))
            })
    }
}
