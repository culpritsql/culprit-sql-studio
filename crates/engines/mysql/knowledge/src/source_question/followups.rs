//! When MySQL's question about a metadata lock is due, what justifies it and what its answer says.
use super::{MysqlAnswer, MysqlMetadataLockFocus, MysqlPrerequisite, MysqlQuestion};
use crate::facts::MysqlFact;
use culprit_model::{Result, i18n::Message};
use culprit_protocol::{
    CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticOriginalRow, ExportedRecord,
    NativeReadContext, TelemetryStream,
    activity::{ActivityBlockingFocusResult, ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    own_followups::{
        CauseQuestions, FollowupCause, FollowupHost, FollowupIncident, FollowupRecord, Nomination, OwnFollowups,
        ReadResponse, RecordedAnswer, RecordedProof, StartsFrom,
    },
    own_rows::Lends,
    source_read::{FollowupOrigin, SeenWork},
};

type Proof<N, L> = MysqlPrerequisite<ActivityRequestFocus<RequestPoint<N, L>>>;

impl<Host, N: RequestSession, L: ActivityLock, Row, Read> OwnFollowups<Host>
    for MysqlFact<Row, Read, ActivityBlockingFocusResult<RequestPoint<N, L>>>
where
    Host: FollowupHost<Activity = RequestPoint<N, L>, Fact: Lends<Self>>,
    RequestPoint<N, L>: Clone + PartialEq,
{
    type Proof = Proof<N, L>;

    fn questions_about(cause: &FollowupCause<'_>) -> CauseQuestions<MysqlQuestion> {
        match cause {
            FollowupCause::LockWait(_) => CauseQuestions::Asks(&[MysqlQuestion::MetadataLockContext]),
            FollowupCause::ClientOutput { .. } | FollowupCause::CurrentWork(_) | FollowupCause::FailedRuns { .. } => {
                CauseQuestions::NoQuestion
            }
        }
    }

    fn nominate(_: MysqlQuestion, _: &Host::Incident) -> Option<Self::Proof> {
        None
    }

    fn origin(_: MysqlQuestion, incident: &Host::Incident) -> Option<FollowupOrigin<'_>> {
        matches!(incident.cause()?, FollowupCause::LockWait(_)).then_some(FollowupOrigin::First)
    }

    fn from_input(
        _: MysqlQuestion,
        _: FollowupOrigin<'_>,
        incident: &Host::Incident,
        source: &Host::Capture,
        row: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Self::Proof>>> {
        let request = incident.request_in(source, row)?.filter(MysqlMetadataLockFocus::is_metadata_lock_focus);
        Ok(request.map(|request| {
            Nomination::of_request(request, |request| MysqlPrerequisite::ObservedMetadataLockWait { request })
        }))
    }

    fn asked(proof: &Self::Proof) -> MysqlQuestion {
        match proof {
            MysqlPrerequisite::ObservedMetadataLockWait { .. } => MysqlQuestion::MetadataLockContext,
        }
    }

    fn matches_original(
        proof: &Self::Proof,
        (basis, _): (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &Host::Capture,
        record: &Host::Record,
    ) -> bool {
        record.activity().is_some_and(|original| proof.request().matches_parent(source, original, basis))
    }

    fn matches_input(
        _: &Self::Proof,
        _: (&DiagnosticEvidenceRef, &Host::Capture, &Host::Record),
        _: &Host::Capture,
        _: &[DiagnosticOriginalRow<'_, Host::Record>],
    ) -> bool {
        false
    }

    fn nominated_by(_: &Self::Proof, _: &Host::Capture, _: &DiagnosticOriginalRow<'_, Host::Record>) -> bool {
        false
    }

    fn fits_incident(proof: &Self::Proof, basis: &DiagnosticEvidenceRef, incident: &Host::Incident) -> bool {
        let request = proof.request();
        basis == incident.first()
            && incident.cause() == Some(FollowupCause::LockWait(&request.original.key))
            && request.is_metadata_lock_focus()
            && incident.is_about(request)
    }

    fn matches_scope(proof: &Self::Proof, scope: &Host::Fact) -> bool {
        let own: Option<&Self> = scope.lend();
        own.and_then(Self::metadata_lock_context).is_some_and(|read| &read.request.focus == proof.request())
    }

    fn keeps(_: &Self::Proof, _: &Host::Record) -> bool {
        true
    }
}

impl<Host, N: RequestSession, L: ActivityLock> RecordedProof<Host> for Proof<N, L>
where
    Host: FollowupHost<Activity = RequestPoint<N, L>>,
{
    fn justifies(&self, basis: &DiagnosticEvidenceRef, target: &CollectionTarget) -> bool {
        let request = self.request();
        request.is_metadata_lock_focus()
            && basis.is_for_stream(TelemetryStream::ActivityObservations)
            && (&request.parent, &request.target) == (basis, target)
    }

    fn starts_from(&self) -> StartsFrom {
        StartsFrom::First
    }

    fn request(&self) -> Option<&ActivityRequestFocus<RequestPoint<N, L>>> {
        Some(self.request())
    }

    fn output_wait(&self) -> Option<&ActivityRequestFocus<RequestPoint<N, L>>> {
        None
    }

    fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        Vec::new()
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

impl<Host: FollowupHost> RecordedAnswer<Host> for MysqlAnswer {
    fn is_valid(&self) -> bool {
        self.metadata_lock().is_valid()
    }

    fn original(&self) -> (&DiagnosticEvidenceRef, &NativeReadContext) {
        let answer = self.metadata_lock();
        (&answer.basis, &answer.basis_context)
    }

    fn result(&self) -> &DiagnosticCaptureRef {
        &self.metadata_lock().result
    }

    fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        self.metadata_lock().references().collect()
    }

    fn response(&self) -> ReadResponse<'_> {
        let answer = self.metadata_lock();
        ReadResponse { context: &answer.result_context, state: answer.source_state, saw_work_at: answer.saw_work_at() }
    }

    fn next_step(&self) -> Option<Message> {
        None
    }

    fn history(&self) -> Vec<Message> {
        match self {
            Self::MetadataLockContext(_) => vec![crate::incident_history::metadata_lock_context()],
        }
    }

    fn without_capture(&self) -> Option<Message> {
        match self {
            Self::MetadataLockContext(_) => Some(crate::incident_history::missing_metadata_lock_context()),
        }
    }
}
