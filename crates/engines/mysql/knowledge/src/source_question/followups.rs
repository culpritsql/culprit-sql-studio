//! When MySQL's question about a metadata lock is due, what justifies it and what its answer says.
use super::{MysqlAnswer, MysqlMetadataLockFocus, MysqlPrerequisite, MysqlQuestion};
use crate::{facts::MysqlFact, metadata_locks::queue::MetadataQueueCandidate};
use culprit_model::{Result, i18n::Message};
use culprit_protocol::{
    CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticOriginalRow, ExportedRecord,
    NativeReadContext, TelemetryStream,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    blocking::queue::MetadataQueueEvidence,
    own_followups::{
        FollowupCapture, FollowupHost, FollowupIncident, FollowupRecord, Nomination, OwnFollowups, ReadResponse,
        RecordedAnswer, RecordedProof, StartsFrom,
    },
    source_read::{FollowupOrigin, SeenWork},
};

/// The request that a read of the metadata locks was about, as its capture recorded it.
pub trait MetadataLockScope<Row> {
    fn locked_request(&self) -> Option<&ActivityRequestFocus<Row>>;
}

type Proof<N, L> = MysqlPrerequisite<ActivityRequestFocus<RequestPoint<N, L>>>;

impl<Host, N: RequestSession, L: ActivityLock, Row, Read, Focus> OwnFollowups<Host> for MysqlFact<Row, Read, Focus>
where
    Host: FollowupHost<Activity = RequestPoint<N, L>, Fact: MetadataLockScope<RequestPoint<N, L>>>,
    RequestPoint<N, L>: Clone + PartialEq,
{
    type Proof = Proof<N, L>;

    fn awaited(_: &Host::Incident) -> Option<MysqlQuestion> {
        None
    }

    fn nominate(_: MysqlQuestion, _: &Host::Incident) -> Option<Self::Proof> {
        None
    }

    fn origin(_: MysqlQuestion, incident: &Host::Incident) -> Option<FollowupOrigin<'_>> {
        incident.lock_wait().map(|_| FollowupOrigin::First)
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

    fn original_context(_: &Self::Proof, original: &Host::Capture) -> Result<NativeReadContext> {
        original.activity_read_context()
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

    fn fits_incident(proof: &Self::Proof, basis: &DiagnosticEvidenceRef, incident: &Host::Incident) -> bool {
        let request = proof.request();
        basis == incident.first()
            && incident.lock_wait() == Some(&request.original.key)
            && request.is_metadata_lock_focus()
            && incident.is_about(request)
    }

    fn matches_scope(proof: &Self::Proof, scope: &Host::Fact) -> bool {
        scope.locked_request() == Some(proof.request())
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

impl<Host: FollowupHost, Resource> RecordedAnswer<Host>
    for MysqlAnswer<MetadataQueueEvidence<Resource, MetadataQueueCandidate>>
{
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
