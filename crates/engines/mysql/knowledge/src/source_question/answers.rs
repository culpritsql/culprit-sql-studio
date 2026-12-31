//! What each of MySQL's questions finds, and what an incident says about it.
use super::{MetadataLockContextAnswer, MysqlAnswer, MysqlPrerequisite, MysqlQuestion};
use crate::{
    conflict_losers::{ConflictLosersAnswer, ConflictRequest},
    diagnostic_incident::MysqlDiagnosticIncident,
    facts::MysqlFact,
    incident_history::missing_metadata_lock_context,
    invalid,
    member_log::{MemberLogAnswer, MemberLogRequest},
    metadata_locks::{MetadataLockContextDescription, MysqlMetadataLockPoint},
    replica_writers::{ReplicaWritersAnswer, differs_from_its_source},
};
use culprit_check_kit::presentation::metadata_queue;
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    DiagnosticEvidenceRef, ExportedRecord,
    activity::{
        ActivityBlockingFocusResult, ActivityFrameEvidence, ActivityFrameRow, ActivityFrameSource, ActivityLock,
        ActivityRequestFocus, RequestPoint, RequestSession,
    },
    derived_diagnosis::explanation::IncidentExplanation,
    own_explanations::{ExplainsAnswers, Reopened, ReopenedCapture, ReportsSessions},
    own_followups::{
        AskedSessions, FollowupHost, FollowupRecord, FreshRead, Nomination, OwnAnswers, RecordsIncident, ShowsIncident,
        VerifiedRead,
    },
    own_rows::Lends,
};

type Asked<N, L> = ActivityBlockingFocusResult<RequestPoint<N, L>>;
type Proof<N, L> = MysqlPrerequisite<ActivityRequestFocus<RequestPoint<N, L>>>;

impl<Host, N, L, Row, Read> OwnAnswers<Host> for MysqlFact<Row, Read, Asked<N, L>>
where
    Host: FollowupHost<
            Activity = RequestPoint<N, L>,
            Fact: Lends<Self>,
            Capture: AskedSessions<Self>
                         + ActivityFrameSource<RequestPoint<N, L>, Record: From<RequestPoint<N, L>>>
                         + RecordsIncident<MysqlDiagnosticIncident, Host::Record>,
            Incident: ShowsIncident<MysqlDiagnosticIncident>,
        >,
    N: RequestSession,
    L: ActivityLock + Lends<MysqlMetadataLockPoint>,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    type Answer = MysqlAnswer;

    fn answer(question: MysqlQuestion, proof: &Proof<N, L>, read: FreshRead<'_, Host>) -> Result<MysqlAnswer> {
        let answer = match question {
            MysqlQuestion::MetadataLockContext => Self::queue_in(read.read).map(MysqlAnswer::from)?,
            MysqlQuestion::GroupMemberLog => Self::member_log_in(read.read).map(MysqlAnswer::from)?,
            MysqlQuestion::ReplicaWriters => Self::replica_writers_in(read.read).map(MysqlAnswer::from)?,
            MysqlQuestion::ConflictLosers => Self::conflict_losers_in(read.read).map(MysqlAnswer::from)?,
        };
        let is_asked = <Self as OwnAnswers<Host>>::matches_participant(&answer, proof);
        is_asked.then_some(answer).ok_or_else(|| locate_error!(invalid()))
    }

    fn answered(answer: &MysqlAnswer) -> MysqlQuestion {
        answer.question()
    }

    /// The answer about a metadata lock names nobody itself. Its capture recorded whose wait it was asked about.
    fn matches_participant(answer: &MysqlAnswer, proof: &Proof<N, L>) -> bool {
        match (answer, proof) {
            (MysqlAnswer::MetadataLockContext(_), MysqlPrerequisite::ObservedMetadataLockWait { .. }) => true,
            (MysqlAnswer::GroupMemberLog(answer), MysqlPrerequisite::MemberGone { loss }) => {
                MemberLogRequest::about(loss) == Some(answer.log.request())
            }
            // The answer is about every login of the server, whatever the channel is called.
            (MysqlAnswer::ReplicaWriters(_), MysqlPrerequisite::ReplicaDiffers { failure }) => {
                differs_from_its_source(failure)
            }
            (MysqlAnswer::ConflictLosers(answer), MysqlPrerequisite::WritesGivenUp { interval }) => {
                ConflictRequest::about(interval) == Some(answer.found.request())
            }
            _ => false,
        }
    }

    fn verify_reopened(
        answer: &MysqlAnswer,
        _: &Proof<N, L>,
        read: VerifiedRead<'_, Host>,
        complete: bool,
    ) -> Result<()> {
        let matches = match answer {
            MysqlAnswer::MetadataLockContext(answer) => Self::still_says(answer, read, complete)?,
            // Its only row can be out of the archive by now. The answer has kept what it said.
            MysqlAnswer::GroupMemberLog(_) | MysqlAnswer::ReplicaWriters(_) | MysqlAnswer::ConflictLosers(_)
                if read.rows.missing_singleton() =>
            {
                true
            }
            MysqlAnswer::GroupMemberLog(answer) => Self::member_log_in(read)? == **answer,
            MysqlAnswer::ReplicaWriters(answer) => Self::replica_writers_in(read)? == **answer,
            MysqlAnswer::ConflictLosers(answer) => Self::conflict_losers_in(read)? == **answer,
        };
        matches.then_some(()).ok_or_else(|| locate_error!(invalid()))
    }

    fn continues(
        _: MysqlQuestion,
        _: &[(&Proof<N, L>, &MysqlAnswer)],
        _: &Host::Incident,
        _: &Host::Capture,
        _: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Proof<N, L>>>> {
        Ok(None)
    }

    fn follows(_: &Proof<N, L>, _: &[(&Proof<N, L>, &MysqlAnswer)]) -> bool {
        true
    }

    fn is_due(_: &Proof<N, L>, _: &[(&Proof<N, L>, &MysqlAnswer)], _: u32) -> bool {
        true
    }

    fn input_from<'a>(_: &Proof<N, L>, _: &'a MysqlAnswer) -> Option<&'a DiagnosticEvidenceRef> {
        None
    }
}

impl<N, L, Row, Read> MysqlFact<Row, Read, Asked<N, L>>
where
    N: RequestSession,
    L: ActivityLock + Lends<MysqlMetadataLockPoint>,
    RequestPoint<N, L>: Clone,
    Self: 'static,
{
    /// What this capture recorded about the read. A capture of anything else is refused.
    fn read_in(source: &impl AskedSessions<Self>) -> Result<&MetadataLockContextDescription<Asked<N, L>>> {
        source.asked_scope().and_then(Self::metadata_lock_context).ok_or_else(|| locate_error!(invalid()))
    }

    /// What the server's log said, from the only row of the read.
    fn member_log_in<Host>(read: VerifiedRead<'_, Host>) -> Result<MemberLogAnswer>
    where
        Host: FollowupHost<Fact: Lends<Self>>,
    {
        let row = read.single_fact::<Self, _>(Self::member_log)?;
        MemberLogAnswer::from_row(read.receipts, row)
    }

    /// Who has changed rows on the replica, from the only row of the read.
    fn replica_writers_in<Host>(read: VerifiedRead<'_, Host>) -> Result<ReplicaWritersAnswer>
    where
        Host: FollowupHost<Fact: Lends<Self>>,
    {
        let row = read.single_fact::<Self, _>(Self::replica_writers)?;
        ReplicaWritersAnswer::from_row(read.receipts, row)
    }

    /// Whose changes were given up, from the only row of the read.
    fn conflict_losers_in<Host>(read: VerifiedRead<'_, Host>) -> Result<ConflictLosersAnswer>
    where
        Host: FollowupHost<Fact: Lends<Self>>,
    {
        let row = read.single_fact::<Self, _>(Self::conflict_losers)?;
        ConflictLosersAnswer::from_row(read.receipts, row)
    }

    /// Everybody who has a ticket for the table, and what that says about the queue.
    fn queue_in<Host>(read: VerifiedRead<'_, Host>) -> Result<MetadataLockContextAnswer>
    where
        Host: FollowupHost<
                Activity = RequestPoint<N, L>,
                Capture: AskedSessions<Self>
                             + ActivityFrameSource<RequestPoint<N, L>, Record: From<RequestPoint<N, L>>>,
            >,
    {
        let source = read.rows.source();
        let asked = Self::read_in(source)?;
        let mut rows = Vec::new();
        for row in read.rows.verified() {
            let row = row?;
            let observation = row.record.activity().ok_or_else(|| locate_error!(invalid()))?;
            rows.push(ActivityFrameRow { observation, reference: Some(row.reference) });
        }
        let sessions = ActivityFrameEvidence::new(source, &rows, true)?;
        let queue = asked.queue(&sessions).map_err(|error| locate_error!(error))?;
        let observations = rows.iter().filter_map(|row| row.reference.cloned()).collect();
        MetadataLockContextAnswer::from_receipts(read.receipts, read.rows.declared(), observations, queue)
    }

    /// Whether the rows that can still be read say the same as the answer.
    fn still_says<Host>(
        answer: &MetadataLockContextAnswer,
        read: VerifiedRead<'_, Host>,
        complete: bool,
    ) -> Result<bool>
    where
        Host: FollowupHost<
                Activity = RequestPoint<N, L>,
                Capture: AskedSessions<Self>
                             + ActivityFrameSource<RequestPoint<N, L>, Record: From<RequestPoint<N, L>>>,
            >,
    {
        if read.rows.declared() as usize != answer.observations.len() {
            return Ok(false);
        }
        if complete {
            return Ok(Self::queue_in(read)? == *answer);
        }
        // Without some of the rows, the number in the header and the places of the others still have to fit.
        for row in read.rows.verified() {
            let row = row?;
            if row.record.activity().is_none() || !answer.matches_sparse_ordinal(row.reference) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl<Host, N, L, Row, Read> ExplainsAnswers<Host> for MysqlFact<Row, Read, Asked<N, L>>
where
    Host: ReportsSessions<
            Activity = RequestPoint<N, L>,
            Fact: Lends<Self>,
            Capture: AskedSessions<Self>
                         + ActivityFrameSource<RequestPoint<N, L>, Record: From<RequestPoint<N, L>>>
                         + RecordsIncident<MysqlDiagnosticIncident, Host::Record>,
            Incident: ShowsIncident<MysqlDiagnosticIncident>,
        >,
    N: RequestSession + Clone,
    L: ActivityLock + Lends<MysqlMetadataLockPoint>,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    fn explain(
        answer: &MysqlAnswer,
        reopened: &Reopened<'_, Host, Proof<N, L>, MysqlAnswer>,
    ) -> Result<IncidentExplanation> {
        let queue = match answer {
            MysqlAnswer::MetadataLockContext(answer) => answer,
            MysqlAnswer::GroupMemberLog(answer) => return Ok(answer.retained_explanation()),
            MysqlAnswer::ReplicaWriters(answer) => return answer.retained_explanation(),
            MysqlAnswer::ConflictLosers(answer) => return answer.retained_explanation(),
        };
        // The queue and everybody in it come from the same capture. With a part of it, nobody is named.
        if !reopened.read.is_complete() {
            let mut incident = IncidentExplanation::default();
            incident.add_limitation(missing_metadata_lock_context());
            return Ok(incident);
        }
        Host::with_sessions(reopened.read, reopened.roster, |sessions| {
            let found = Self::read_in(sessions.source())?.queue(sessions)?;
            queue.retained_explanation(metadata_queue::report(found), sessions)
        })
    }
}
