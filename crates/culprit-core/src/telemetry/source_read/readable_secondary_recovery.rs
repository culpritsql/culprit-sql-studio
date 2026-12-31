//! A native recovery question preserves the affected original and a separately acquired local-secondary point.

use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, DiagnosticEvidenceRef, ExportedRecord,
    IncidentJournal, Result, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion, VerifiedRead, invalid,
};
use crate::facts::EngineFact;
use crate::telemetry::{
    DiagnosticEpisode, DiagnosticOriginalRow, DiagnosticSignal, RequestFocusPolicy, TelemetryRecord,
};
use culprit_model::i18n::Message;
pub use culprit_protocol::secondary_recovery::ReadableSecondaryRecoveryAnswer;
use culprit_protocol::{
    ActivityCondition, CollectionTarget, DiagnosticCaptureRef, NativeReadContext, TelemetryStream,
    own_followups::{
        CauseQuestions, FollowupCapture, FollowupCause, FollowupIncident, FollowupRecord, FreshRead, Nomination,
        OwnAnswers, OwnFollowups, ReadResponse, RecordedAnswer, RecordedProof, StartsFrom,
    },
    secondary_recovery::{SecondaryReader, SecondaryRecovery},
    source_read::{FollowupOrigin, SeenWork},
};

fn is_long_running(episode: &DiagnosticEpisode) -> bool {
    matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
}

impl OwnFollowups<IncidentJournal> for SecondaryRecovery {
    type Proof = SecondaryReader<ActivityObservation>;

    fn questions_about(cause: &FollowupCause<'_>) -> CauseQuestions<()> {
        match cause {
            FollowupCause::CurrentWork(_) | FollowupCause::UnseenWork(_) => CauseQuestions::Asks(&[()]),
            FollowupCause::LockWait(_) | FollowupCause::ClientOutput { .. } | FollowupCause::StatementHour { .. } => {
                CauseQuestions::NoQuestion
            }
        }
    }

    fn nominate((): (), _: &DiagnosticEpisode) -> Option<Self::Proof> {
        None
    }

    fn origin((): (), episode: &DiagnosticEpisode) -> Option<FollowupOrigin<'_>> {
        is_long_running(episode).then_some(FollowupOrigin::First)
    }

    fn from_input(
        (): (),
        _: FollowupOrigin<'_>,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        (reference, row): (&DiagnosticEvidenceRef, &ExportedRecord),
    ) -> Result<Option<Nomination<Self::Proof>>> {
        let request = episode.request_from_activity_export(source, reference, row)?;
        let reader = request.filter(RequestFocusPolicy::is_readable_secondary_recovery_focus);
        Ok(reader.map(|request| Nomination::of_request(request, |request| SecondaryReader { request })))
    }

    /// The row of the poll has already started it.
    fn from_asked((): (), _: &DiagnosticEpisode, _: &ActivityRequestFocus) -> Result<Option<Nomination<Self::Proof>>> {
        Ok(None)
    }

    fn asked(_: &Self::Proof) {}

    fn matches_original(
        proof: &Self::Proof,
        (basis, _): (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        record.activity().is_some_and(|original| proof.request.matches_parent(source, original, basis))
    }

    fn matches_input(
        _: &Self::Proof,
        _: (&DiagnosticEvidenceRef, &CollectionDescription, &TelemetryRecord),
        _: &CollectionDescription,
        _: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        false
    }

    fn nominated_by(_: &Self::Proof, _: &CollectionDescription, _: &DiagnosticOriginalRow<'_>) -> bool {
        false
    }

    fn fits_incident(proof: &Self::Proof, basis: &DiagnosticEvidenceRef, episode: &DiagnosticEpisode) -> bool {
        *basis == episode.first
            && is_long_running(episode)
            && proof.request.parent == episode.first
            && proof.request.is_readable_secondary_recovery_focus()
            && episode.matches_recorded_request_origin(&proof.request)
    }

    fn matches_scope(_: &Self::Proof, _: &EngineFact) -> bool {
        false
    }

    fn keeps(_: &Self::Proof, _: &TelemetryRecord) -> bool {
        true
    }
}

impl OwnAnswers<IncidentJournal> for SecondaryRecovery {
    type Answer = Box<ReadableSecondaryRecoveryAnswer>;

    fn answer((): (), proof: &Self::Proof, read: FreshRead<'_, IncidentJournal>) -> Result<Self::Answer> {
        recovery_answer(read.read, &proof.request).map(Box::new)
    }

    fn answered(_: &Self::Answer) {}

    fn matches_participant(_: &Self::Answer, _: &Self::Proof) -> bool {
        true
    }

    fn verify_reopened(answer: &Self::Answer, proof: &Self::Proof, read: VerifiedRead<'_>, _: bool) -> Result<()> {
        let matches = if read.rows.missing_singleton() {
            answer.observation.is_some()
        } else {
            recovery_answer(read, &proof.request)? == **answer
        };
        matches.then_some(()).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }

    fn continues(
        (): (),
        _: &[(&Self::Proof, &Self::Answer)],
        _: &DiagnosticEpisode,
        _: &CollectionDescription,
        _: (&DiagnosticEvidenceRef, &ExportedRecord),
    ) -> Result<Option<Nomination<Self::Proof>>> {
        Ok(None)
    }

    fn follows(_: &Self::Proof, _: &[(&Self::Proof, &Self::Answer)]) -> bool {
        true
    }

    fn is_due(_: &Self::Proof, _: &[(&Self::Proof, &Self::Answer)], _: u32) -> bool {
        true
    }

    fn input_from<'a>(_: &Self::Proof, _: &'a Self::Answer) -> Option<&'a DiagnosticEvidenceRef> {
        None
    }
}

impl RecordedProof<IncidentJournal> for SecondaryReader<ActivityObservation> {
    fn justifies(&self, basis: &DiagnosticEvidenceRef, target: &CollectionTarget) -> bool {
        self.request.is_readable_secondary_recovery_focus()
            && basis.is_for_stream(TelemetryStream::ActivityObservations)
            && (&self.request.parent, &self.request.target) == (basis, target)
    }

    fn starts_from(&self) -> StartsFrom {
        StartsFrom::First
    }

    fn request(&self) -> Option<&ActivityRequestFocus> {
        Some(&self.request)
    }

    fn output_wait(&self) -> Option<&ActivityRequestFocus> {
        None
    }

    fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        vec![&self.request.parent]
    }

    fn observation(&self) -> Option<&DiagnosticEvidenceRef> {
        None
    }

    fn selects_rows(&self) -> bool {
        false
    }

    fn history(&self) -> Vec<Message> {
        Vec::new()
    }
}

impl RecordedAnswer<IncidentJournal> for ReadableSecondaryRecoveryAnswer {
    fn is_valid(&self) -> bool {
        recovery_answer_is_valid(self)
    }

    fn original(&self) -> (&DiagnosticEvidenceRef, &NativeReadContext) {
        (&self.basis, &self.basis_context)
    }

    fn result(&self) -> &DiagnosticCaptureRef {
        &self.result
    }

    fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        self.references().collect()
    }

    fn response(&self) -> ReadResponse<'_> {
        ReadResponse { context: &self.result_context, state: self.source_state, saw_work_at: self.saw_work_at() }
    }

    /// It is about one request that waits for a lock, and nobody asks about another one.
    fn came_too_late(&self) -> bool {
        false
    }

    fn next_step(&self) -> Option<Message> {
        None
    }

    fn history(&self) -> Vec<Message> {
        culprit_checks::views::secondary_recovery::answer_reasons(self.observation.is_some())
    }

    fn without_capture(&self) -> Option<Message> {
        None
    }
}

impl SourceReadFocus {
    pub fn readable_secondary_request(&self) -> Option<&ActivityRequestFocus> {
        match &self.prerequisite {
            SourceReadPrerequisite::ObservedReadableSecondaryReader(SecondaryReader { request })
                if self.question == SourceReadQuestion::ReadableSecondaryRecovery && self.is_valid() =>
            {
                Some(request)
            }
            _ => None,
        }
    }
}

pub(crate) fn recovery_answer_is_valid(answer: &ReadableSecondaryRecoveryAnswer) -> bool {
    answer.is_valid_for(crate::telemetry::supports_readable_secondary_recovery)
}

pub(crate) fn recovery_answer_matches_observation(
    answer: &ReadableSecondaryRecoveryAnswer,
    row: &crate::Observation,
) -> bool {
    row.body.engine_fact().is_some_and(|fact| fact.matches_readable_secondary_recovery_answer(answer))
}

fn recovery_answer(read: VerifiedRead<'_>, request: &ActivityRequestFocus) -> Result<ReadableSecondaryRecoveryAnswer> {
    let source = read.rows.source();
    let observation = match read.rows.optional_record()? {
        Some(row) => {
            let fact = row.record.own_fact();
            if !fact.is_some_and(|fact| fact.fits_readable_secondary_recovery_request(request, source)) {
                return Err(culprit_model::locate_error!(invalid()));
            }
            Some(row.reference.clone())
        }
        None => None,
    };
    let read = read.receipts;
    let answer = ReadableSecondaryRecoveryAnswer {
        basis: read.basis,
        basis_context: read.basis_context,
        result: read.result,
        result_context: read.result_context,
        source_state: read.source_state,
        observation,
    };
    if !recovery_answer_is_valid(&answer) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    Ok(answer)
}
