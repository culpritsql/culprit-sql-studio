//! A current lock closure may explain its exact original request; it never proves historical recovery.
use super::{DiagnosticCheckpoint, DiagnosticFocusUpdate, focused_checkpoint, invalid};
use crate::facts::RequestWorkRules;
use crate::telemetry::{
    ActivityFrameEvidence, ActivityObservation, ActivityRequestFocus, CollectionDescription, DiagnosticActivityRow,
    DiagnosticEpisode, DiagnosticInvestigationIntent, DiagnosticReport,
};
use culprit_checks::blocking::remember_texts;
use culprit_model::error::Result;
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_protocol::activity::{ChainRead, WorkText};
use culprit_protocol::diagnostic_revision::{FocusResult, NewAnswer};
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
    let own_rows = rows.iter().map(|row| row.observation).collect();
    let answered = result.read(own_rows, &read.observed_until, input);
    let update = checkpoint.apply(
        [&result.focus.parent],
        |before| before.analysis.needs_work() && before.matches_blocking_focus(&result.focus),
        |before| {
            let own_text = answered.text_of(&result.focus.original).filter(|text| text.is_known());
            let known = own_text.is_some() || result.chain.answers.iter().any(|answer| answer.is_known());
            let found = |found: FocusResult<DiagnosticReport>| found.with_answer(NewAnswer::of(&answered));
            let late = result.chain.ran_out_of_time().then(DiagnosticAnalysisIssue::not_in_time);
            // This incident is about one request, and asked the read only for its statement.
            let is_alone = before.signal.asks_about_its_work();
            // Without a lock there is no chain to follow, so nobody looked who waits now. The texts are all that was asked for.
            if is_alone || !result.focus.is_blocking_focus() {
                let refused = |code| DiagnosticAnalysisIssue::SourceUnavailable { code: Some(code), stopped: None };
                return Ok(match (late, result.chain.refused_statements()) {
                    (Some(late), _) => FocusResult::partial(None, late),
                    (None, Some(code)) => FocusResult::unresolved(None, refused(code)),
                    (None, None) if is_alone && has_more_to_ask(&result.focus, own_text) => {
                        found(FocusResult::awaiting_context(None))
                    }
                    (None, None) if known => FocusResult::answered(NewAnswer::of(&answered)),
                    (None, None) if is_alone => FocusResult::missing_detail(result.binding),
                    (None, None) => FocusResult::partial(None, DiagnosticAnalysisIssue::NativeContextGone),
                });
            }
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
                let issue = if frame.has_complete_owner_context(result) {
                    late
                } else if result.closure.is_limited() {
                    Some(DiagnosticAnalysisIssue::BudgetExhausted)
                } else {
                    late.or(Some(DiagnosticAnalysisIssue::EvidenceUnavailable))
                };
                let explained = match issue {
                    None => FocusResult::analyzed(report),
                    Some(issue) => FocusResult::partial(Some(report), issue),
                };
                return Ok(found(if result.chain.has_gaps() { explained.with_gaps() } else { explained }));
            }
            let brought = known.then_some(DiagnosticAnalysisIssue::OnlyStatements);
            Ok(match late.or(brought) {
                Some(issue) => found(FocusResult::partial(None, issue)),
                None => FocusResult::missing_detail(result.binding),
            })
        },
    )?;
    with_texts_remembered(update, Some(&answered))
}

/// Whether the engine's read about the work of a request finds the one that runs this.
fn has_more_to_ask(focus: &ActivityRequestFocus, text: Option<WorkText<'_>>) -> bool {
    let statement = text.and_then(|text| text.statement.shown_text());
    statement.is_some_and(|statement| {
        RequestWorkRules::of(&focus.target.engine()).is_some_and(|rules| rules.finds(Some(&statement)))
    })
}

/// The next incidents can show the texts that this read brought back.
pub(super) fn with_texts_remembered(
    mut update: DiagnosticFocusUpdate,
    read: Option<&ChainRead<'_, ActivityObservation>>,
) -> Result<DiagnosticFocusUpdate> {
    if let Some(read) = read
        && let Some(watch) = update.checkpoint.watches.of_mut(&read.focus.partition)
    {
        remember_texts(read, watch)?;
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
