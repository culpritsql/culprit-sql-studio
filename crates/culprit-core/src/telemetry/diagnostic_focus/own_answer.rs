//! The answer to a question that only one engine asks. The engine says what its read shows, and every incident that asked
//! gets it. The affected request keeps its original evidence, and the answer never says that its trouble is over.
use super::{
    DiagnosticCheckpoint, DiagnosticFocusUpdate, blocking::with_texts_remembered, focused_checkpoint, invalid,
};
use crate::facts::EngineFact;
use crate::telemetry::{
    ActivityFrameEvidence, ActivityObservation, CollectionDescription, DiagnosticEpisode,
    DiagnosticInvestigationIntent, DiagnosticOriginalRow, DiagnosticReport, EngineDiagnosis, EngineFocus,
    TelemetryRecord,
};
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticOriginals,
    diagnostic_revision::{NativeAnswer, NewAnswer},
    own_focus::{AnswerOf, AnswerRead, OwnAnswer},
};

/// `poll` is the one that the question was made from. The caller loads it if the read names it, and proves the question
/// before it asks.
pub fn analyze_diagnostic_own_answer(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticOriginalRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
    poll: Option<&ActivityFrameEvidence<'_>>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let AnswerOf { found, texts } = source.own_answer(input, rows, poll)?;
    let question = source.diagnostic_focus().ok_or_else(|| locate_error!(invalid()))?;
    if previous.target != *question.target() {
        return Err(locate_error!(invalid()));
    }
    let update = checkpoint.apply(
        question.references(),
        |before| before.analysis.needs_work() && before.matches_focus(&question),
        |before| {
            let found = found.clone().map(|answer| before.with_what_was_known(answer));
            let found = found.within_input_budget(question.references().chain([&before.latest]))?;
            Ok(texts.iter().fold(found, |found, read| found.with_answer(NewAnswer::of(read))))
        },
    )?;
    with_texts_remembered(update, texts.as_ref())
}

impl CollectionDescription {
    /// This capture as the answer to a question that only its engine asks, and what that question was.
    fn answer_read<'a>(
        &'a self,
        capture: &'a DiagnosticCaptureRef,
        rows: &[DiagnosticOriginalRow<'a>],
        poll: Option<&'a ActivityFrameEvidence<'a>>,
    ) -> Result<(&'a EngineFact, AnswerRead<'a, Self, ActivityObservation>)> {
        let scope = self.own_scope().filter(|_| self.observation.covers_request());
        let scope = scope.ok_or_else(|| locate_error!(invalid()))?;
        DiagnosticOriginals::new(self, capture, rows)?;
        if self.original_lock_wait().is_some() {
            let frame = poll.ok_or_else(|| locate_error!(invalid()))?;
            if !crate::telemetry::is_proven(scope, frame, None)? {
                return Err(locate_error!(invalid()));
            }
        }
        let observed = |row: &DiagnosticOriginalRow<'a>| Some((row.reference, row.record.operational()?));
        let rows = rows.iter().map(observed).collect::<Option<Vec<_>>>();
        let mut rows = rows.ok_or_else(|| locate_error!(invalid()))?;
        // The archive can return them in another order.
        rows.sort_by_key(|(reference, _)| reference.row_ordinal);
        Ok((scope, AnswerRead { source: self, capture, rows, poll }))
    }

    fn own_answer<'a>(
        &'a self,
        capture: &'a DiagnosticCaptureRef,
        rows: &[DiagnosticOriginalRow<'a>],
        poll: Option<&'a ActivityFrameEvidence<'a>>,
    ) -> Result<AnswerOf<'a, ActivityObservation, EngineDiagnosis>> {
        let (scope, read) = self.answer_read(capture, rows, poll)?;
        EngineFocus::read(scope, &read).unwrap_or_else(|| Err(locate_error!(invalid())))
    }

    /// What the engine says about a row of this capture. The caller gives all rows of the capture. `None` if the answer is
    /// about another row, or if the rows aren't the ones of the read.
    pub(in crate::telemetry) fn own_answer_about(
        &self,
        observation: &DiagnosticEvidenceRef,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Option<EngineDiagnosis> {
        let capture = observation.capture_ref();
        let answer = self.own_answer(&capture, rows, None).ok()?;
        answer.found.report().filter(|report| report.inputs().observation == observation).cloned()
    }

    /// Whether this capture has every row that a saved answer names, each in its role. The caller loads and proves the
    /// poll as it does for [`analyze_diagnostic_own_answer`].
    pub(in crate::telemetry) fn has_rows_of(
        &self,
        saved: &DiagnosticReport,
        rows: &[DiagnosticOriginalRow<'_>],
        poll: Option<&ActivityFrameEvidence<'_>>,
    ) -> bool {
        let DiagnosticReport::Native(answer) = saved else { return false };
        let capture = answer.inputs().observation.capture_ref();
        saved.is_valid()
            && self
                .answer_read(&capture, rows, poll)
                .is_ok_and(|(scope, read)| EngineFocus::has_rows_of(scope, &read, answer))
    }
}

impl DiagnosticEpisode {
    /// Whether this incident asked what the capture answers, and the answer can be about this row of it. One row shows no
    /// more than that, see [`CollectionDescription::has_rows_of`].
    pub(in crate::telemetry) fn answer_can_be_about(
        &self,
        answer: &EngineDiagnosis,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        let Some(row) = source.later_row(answer.inputs().observation, record) else { return false };
        let is_of_the_read = record
            .operational()
            .zip(source.observation.snapshot())
            .is_some_and(|(point, snapshot)| point.is_valid() && snapshot.accepts(point.stream(), &point.source));
        is_of_the_read
            && self.is_valid()
            && EngineFocus::of_answer(row.scope).is_some_and(|question| {
                question.participant().matches_capture_scope(source) && question.is_asked_by(self)
            })
            && EngineFocus::is_about(&row, answer)
    }

    fn with_what_was_known(&self, answer: EngineDiagnosis) -> EngineDiagnosis {
        match &self.report {
            Some(DiagnosticReport::Native(earlier)) => answer.following(earlier),
            _ => answer,
        }
    }
}
