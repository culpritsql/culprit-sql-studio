//! When MySQL's questions are due, and what justifies them.
use super::{MysqlMetadataLockFocus, MysqlPrerequisite, MysqlQuestion};
use crate::{
    conflict_losers::ConflictRequest, diagnostic_incident::MysqlDiagnosticIncident, facts::MysqlFact,
    incidents::MysqlChannelFailure, member_history::ReplicationMemberInterval, member_log::MemberLogRequest,
    member_loss::GroupMemberLoss, replica_writers::differs_from_its_source,
};
use culprit_check_kit::declared_incident::IncidentCase;
use culprit_model::{Result, i18n::Message};
use culprit_protocol::{
    CollectionTarget, DiagnosticEvidenceRef, DiagnosticOriginalRow, ExportedRecord, TelemetryStream,
    activity::{ActivityBlockingFocusResult, ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    own_followups::{
        CauseQuestions, FollowupCause, FollowupHost, FollowupIncident, FollowupRecord, Nomination, OwnFollowups,
        RecordedProof, RecordsIncident, ShowsIncident, StartsFrom,
    },
    own_rows::Lends,
    source_read::FollowupOrigin,
};

type Proof<N, L> = MysqlPrerequisite<ActivityRequestFocus<RequestPoint<N, L>>>;

/// The member that is missing, if the incident is about one.
fn lost_member<Host>(incident: &Host::Incident) -> Option<&GroupMemberLoss>
where
    Host: FollowupHost<Incident: ShowsIncident<MysqlDiagnosticIncident>>,
{
    if let MysqlDiagnosticIncident::GroupMemberGone { loss } = incident.own_incident()? { Some(loss) } else { None }
}

/// The channel that stopped, if the incident is about one whose rows aren't its source's.
fn differing_replica<Host>(incident: &Host::Incident) -> Option<&MysqlChannelFailure>
where
    Host: FollowupHost<Incident: ShowsIncident<MysqlDiagnosticIncident>>,
{
    let MysqlDiagnosticIncident::ChannelStopped(failure) = incident.own_incident()? else { return None };
    Some(failure).filter(|failure| differs_from_its_source(failure))
}

/// The two reads between which a member had to give up changes, if the incident is about that.
fn given_up_writes<Host>(incident: &Host::Incident) -> Option<&ReplicationMemberInterval>
where
    Host: FollowupHost<Incident: ShowsIncident<MysqlDiagnosticIncident>>,
{
    let MysqlDiagnosticIncident::ReplicationMemberChange { interval } = incident.own_incident()? else { return None };
    Some(interval.as_ref()).filter(|interval| ConflictRequest::about(interval).is_some())
}

impl<Host, N: RequestSession, L: ActivityLock, Row, Read> OwnFollowups<Host>
    for MysqlFact<Row, Read, ActivityBlockingFocusResult<RequestPoint<N, L>>>
where
    Host: FollowupHost<
            Activity = RequestPoint<N, L>,
            Fact: Lends<Self>,
            Capture: RecordsIncident<MysqlDiagnosticIncident, Host::Record>,
            Incident: ShowsIncident<MysqlDiagnosticIncident>,
        >,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    type Proof = Proof<N, L>;

    fn questions_about(cause: &FollowupCause<'_>) -> CauseQuestions<MysqlQuestion> {
        match cause {
            FollowupCause::LockWait(_) => CauseQuestions::Asks(&[MysqlQuestion::MetadataLockContext]),
            FollowupCause::ClientOutput { .. }
            | FollowupCause::CurrentWork(_)
            | FollowupCause::UnseenWork(_)
            | FollowupCause::StatementHour { .. } => CauseQuestions::NoQuestion,
        }
    }

    /// These incidents already say everything that their question needs.
    fn nominate(question: MysqlQuestion, incident: &Host::Incident) -> Option<Self::Proof> {
        match question {
            MysqlQuestion::GroupMemberLog => {
                let loss = lost_member::<Host>(incident).filter(|loss| MemberLogRequest::about(loss).is_some())?;
                Some(MysqlPrerequisite::MemberGone { loss: Box::new(loss.clone()) })
            }
            MysqlQuestion::ReplicaWriters => {
                let failure = Box::new(differing_replica::<Host>(incident)?.clone());
                Some(MysqlPrerequisite::ReplicaDiffers { failure })
            }
            MysqlQuestion::ConflictLosers => {
                let interval = Box::new(given_up_writes::<Host>(incident)?.clone());
                Some(MysqlPrerequisite::WritesGivenUp { interval })
            }
            MysqlQuestion::MetadataLockContext => None,
        }
    }

    fn origin(question: MysqlQuestion, incident: &Host::Incident) -> Option<FollowupOrigin<'_>> {
        match question {
            MysqlQuestion::MetadataLockContext => {
                matches!(incident.cause()?, FollowupCause::LockWait(_)).then_some(FollowupOrigin::First)
            }
            MysqlQuestion::GroupMemberLog | MysqlQuestion::ReplicaWriters | MysqlQuestion::ConflictLosers => None,
        }
    }

    fn from_input(
        question: MysqlQuestion,
        _: FollowupOrigin<'_>,
        incident: &Host::Incident,
        source: &Host::Capture,
        row: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Self::Proof>>> {
        if question != MysqlQuestion::MetadataLockContext {
            return Ok(None);
        }
        let request = incident.request_in(source, row)?.filter(MysqlMetadataLockFocus::is_metadata_lock_focus);
        Ok(request.map(|request| {
            Nomination::of_request(request, |request| MysqlPrerequisite::ObservedMetadataLockWait { request })
        }))
    }

    fn from_asked(
        _: MysqlQuestion,
        _: &Host::Incident,
        _: &ActivityRequestFocus<Host::Activity>,
    ) -> Result<Option<Nomination<Self::Proof>>> {
        Ok(None)
    }

    fn asked(proof: &Self::Proof) -> MysqlQuestion {
        proof.question()
    }

    fn matches_original(
        proof: &Self::Proof,
        (basis, _): (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &Host::Capture,
        record: &Host::Record,
    ) -> bool {
        match proof {
            MysqlPrerequisite::ObservedMetadataLockWait { request } => {
                record.activity().is_some_and(|original| request.matches_parent(source, original, basis))
            }
            MysqlPrerequisite::MemberGone { loss } => {
                let own: Option<&Self> = record.own_fact().and_then(|fact| fact.lend());
                loss.still_missing.reference == *basis
                    && own.and_then(Self::group_member).is_some_and(|member| loss.is_listed_by(member))
            }
            MysqlPrerequisite::ReplicaDiffers { failure } => {
                let shown = source.recorded_incident(record);
                shown.is_some_and(|shown| shown == MysqlDiagnosticIncident::ChannelStopped((**failure).clone()))
            }
            // The row alone shows only what the member had counted by then.
            MysqlPrerequisite::WritesGivenUp { interval } => {
                let own: Option<&Self> = record.own_fact().and_then(|fact| fact.lend());
                own.and_then(|fact| fact.member_reading(basis)).as_ref() == Some(&interval.after)
            }
        }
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
        basis == incident.first()
            && match proof {
                MysqlPrerequisite::ObservedMetadataLockWait { request } => {
                    incident.cause() == Some(FollowupCause::LockWait(&request.original.key))
                        && request.is_metadata_lock_focus()
                        && incident.is_about(request)
                }
                MysqlPrerequisite::MemberGone { loss } => lost_member::<Host>(incident) == Some(loss),
                MysqlPrerequisite::ReplicaDiffers { failure } => differing_replica::<Host>(incident) == Some(failure),
                MysqlPrerequisite::WritesGivenUp { interval } => given_up_writes::<Host>(incident) == Some(interval),
            }
    }

    fn matches_scope(proof: &Self::Proof, scope: &Host::Fact) -> bool {
        let own: Option<&Self> = scope.lend();
        let asked = own.and_then(Self::metadata_lock_context).map(|read| &read.request.focus);
        asked.is_some() && asked == proof.waiting_request()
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
        match self {
            Self::ObservedMetadataLockWait { request } => {
                request.is_metadata_lock_focus()
                    && basis.is_for_stream(TelemetryStream::ActivityObservations)
                    && (&request.parent, &request.target) == (basis, target)
            }
            Self::MemberGone { loss } => {
                MemberLogRequest::about(loss).is_some()
                    && basis.is_for_stream(TelemetryStream::OperationalSamples)
                    && loss.still_missing.reference == *basis
                    && matches!(target, CollectionTarget::Shared(server) if crate::instance::is_instance(server))
            }
            Self::ReplicaDiffers { failure } => {
                differs_from_its_source(failure)
                    && basis.is_for_stream(TelemetryStream::ReplicationSamples)
                    && failure.can_open_from(&basis.native_key)
                    && matches!(target, CollectionTarget::Database(replica) if replica.engine == crate::ID)
            }
            Self::WritesGivenUp { interval } => {
                ConflictRequest::about(interval).is_some()
                    && basis.is_for_stream(TelemetryStream::OperationalSamples)
                    && interval.after.reference == *basis
                    && matches!(target, CollectionTarget::Shared(server) if crate::instance::is_instance(server))
            }
        }
    }

    fn starts_from(&self) -> StartsFrom {
        StartsFrom::First
    }

    fn request(&self) -> Option<&ActivityRequestFocus<RequestPoint<N, L>>> {
        self.waiting_request()
    }

    fn output_wait(&self) -> Option<&ActivityRequestFocus<RequestPoint<N, L>>> {
        None
    }

    /// What was read before the row that opened the incident.
    fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        match self {
            Self::MemberGone { loss } => vec![&loss.listed.reference, &loss.missing.reference],
            Self::WritesGivenUp { interval } => vec![&interval.before.reference],
            Self::ObservedMetadataLockWait { .. } | Self::ReplicaDiffers { .. } => vec![],
        }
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
