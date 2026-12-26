//! A native recovery question preserves the affected original and a separately acquired local-secondary point.

use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, DiagnosticEvidenceRef, ExportedRecord,
    IncidentJournal, Result, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion, SourceReadStages, invalid,
};
use crate::telemetry::source_read::answer::{SourceReadOriginals, response::SourceReadResponse};
use crate::telemetry::{
    DiagnosticEpisode, DiagnosticOriginalRow, DiagnosticSignal, RequestFocusPolicy, TelemetryRecord,
};
use culprit_model::i18n::Message;
pub use culprit_protocol::secondary_recovery::ReadableSecondaryRecoveryAnswer;
use culprit_protocol::{
    ActivityCondition, CollectionTarget, DiagnosticCaptureRef, NativeReadContext, TelemetryStream,
    own_followups::{
        FollowupRecord, Nomination, OwnAnswer, OwnAnswers, OwnFollowups, OwnProof, ReadResponse, RecordedAnswer,
        RecordedProof, StartsFrom,
    },
    secondary_recovery::{SecondaryReader, SecondaryRecovery},
    source_read::{FollowupOrigin, SeenWork},
};

fn is_long_running(episode: &DiagnosticEpisode) -> bool {
    matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
}

impl OwnFollowups<IncidentJournal> for SecondaryRecovery {
    type Proof = SecondaryReader<ActivityObservation>;

    fn awaited(_: &DiagnosticEpisode) -> Option<()> {
        None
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

    fn asked(_: &Self::Proof) {}
}

impl OwnAnswers<IncidentJournal> for SecondaryRecovery {
    type Answer = Box<ReadableSecondaryRecoveryAnswer>;

    fn answer((): (), proof: &Self::Proof, originals: SourceReadOriginals<'_>) -> Result<Self::Answer> {
        originals.response.readable_secondary_recovery_answer(&proof.request).map(Box::new)
    }

    fn answered(_: &Self::Answer) {}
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

impl OwnProof<IncidentJournal> for SecondaryReader<ActivityObservation> {
    fn original_context(&self, original: &CollectionDescription) -> Result<NativeReadContext> {
        original.activity_read_context()
    }

    fn matches_original(
        &self,
        (basis, _): (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        record.activity().is_some_and(|original| self.request.matches_parent(source, original, basis))
    }

    fn matches_input(
        &self,
        _: (&DiagnosticEvidenceRef, &CollectionDescription, &TelemetryRecord),
        _: &CollectionDescription,
        _: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        false
    }

    fn fits_incident(&self, basis: &DiagnosticEvidenceRef, episode: &DiagnosticEpisode) -> bool {
        *basis == episode.first
            && is_long_running(episode)
            && self.request.parent == episode.first
            && self.request.is_readable_secondary_recovery_focus()
            && episode.matches_recorded_request_origin(&self.request)
    }

    fn follows(&self, _: &SourceReadStages) -> bool {
        true
    }

    fn is_due(&self, _: &DiagnosticEpisode, _: u32) -> bool {
        true
    }

    fn matches_scope(&self, _: &crate::facts::EngineFact) -> bool {
        false
    }

    fn keeps(&self, _: &TelemetryRecord) -> bool {
        true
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

    fn next_step(&self) -> Option<Message> {
        None
    }

    fn history(&self) -> Vec<Message> {
        culprit_checks::views::secondary_recovery::answer_reasons(self.observation.is_some())
    }
}

impl OwnAnswer<IncidentJournal> for ReadableSecondaryRecoveryAnswer {
    type Proof = SecondaryReader<ActivityObservation>;

    fn matches_participant(&self, _: &Self::Proof) -> bool {
        true
    }

    fn verify_reopened(&self, proof: &Self::Proof, response: SourceReadResponse<'_>, _: bool) -> Result<()> {
        let matches = if response.rows.missing_singleton() {
            self.observation.is_some()
        } else {
            response.readable_secondary_recovery_answer(&proof.request)? == *self
        };
        matches.then_some(()).ok_or_else(|| culprit_model::locate_error!(invalid()))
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

impl SourceReadResponse<'_> {
    fn readable_secondary_recovery_answer(
        self,
        request: &ActivityRequestFocus,
    ) -> Result<ReadableSecondaryRecoveryAnswer> {
        let observation = match self.optional_point()? {
            Some((receipt, point)) => {
                let crate::ObservationBody::Engine(fact) = &point.body else {
                    return Err(culprit_model::locate_error!(invalid()));
                };
                if !fact.fits_readable_secondary_recovery_request(request, self.rows.source()) {
                    return Err(culprit_model::locate_error!(invalid()));
                }
                Some(receipt.clone())
            }
            None => None,
        };
        let read = self.receipts;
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
}
