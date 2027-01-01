//! An engine that exists only here asks the same question twice, and the second time needs its first answer. It's written
//! as an engine's knowledge is: for every host that lends it its own facts and signals, and without naming one.
use super::activity_fixture::{Point, Record, Source, receipts, running, source};
use culprit_model::{Result, SourceState, error_detail::CollectionStop, i18n::Message};
use culprit_protocol::{
    CaptureExport, CollectionTarget, DatasetFields, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticOriginalRow,
    ExportedRecord, NativeReadContext, QueryHistoryDescription, SourcePartition,
    activity::ActivityRequestFocus,
    own_datasets::OwnQuestions,
    own_followups::{
        CauseQuestions, FollowupCapture, FollowupCause, FollowupHost, FollowupIncident, FollowupRecord, FoundRequest,
        FreshRead, Nomination, OwnAnswers, OwnFollowups, ReadResponse, RecordedAnswer, RecordedProof, ShowsSignal,
        StartsFrom, VerifiedRead, earlier_input,
    },
    own_rows::{FactOwner, Lends, MemberReads},
    secondary_recovery::SecondaryRecovery,
    source_read::{FollowupOrigin, QuestionDefinition, SnapshotReceipts},
};
use std::convert::Infallible;

mod explained;

/// The host fills in its own row, so the engine never knows it.
enum OwnFact<Row> {
    Watched(Row),
}

struct OwnWait;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Proof {
    Wait,
    Again { after: u32 },
}

struct Answer {
    seconds: u32,
    read: SnapshotReceipts,
}

impl<Row> FactOwner for OwnFact<Row> {
    type Dataset = Infallible;
    type Question = ();
    const MEMBER_READS: Option<MemberReads<Infallible>> = None;
}

impl<Row> OwnQuestions for OwnFact<Row> {
    const QUESTIONS: &'static [()] = &[()];

    fn definition((): ()) -> QuestionDefinition<DatasetFields<Infallible>> {
        SecondaryRecovery::definition(())
    }

    fn admit_before((): ()) -> Option<()> {
        None
    }

    fn history_reuse((): ()) -> Option<(Message, [Message; 2])> {
        None
    }
}

impl<Host: FollowupHost> RecordedProof<Host> for Proof {
    fn justifies(&self, _: &DiagnosticEvidenceRef, _: &CollectionTarget) -> bool {
        true
    }

    fn starts_from(&self) -> StartsFrom {
        if *self == Self::Wait { StartsFrom::First } else { StartsFrom::Continuation }
    }

    fn request(&self) -> Option<&ActivityRequestFocus<Host::Activity>> {
        None
    }

    fn output_wait(&self) -> Option<&ActivityRequestFocus<Host::Activity>> {
        None
    }

    fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        vec![]
    }

    fn observation(&self) -> Option<&DiagnosticEvidenceRef> {
        None
    }

    fn selects_rows(&self) -> bool {
        false
    }

    fn history(&self) -> Vec<Message> {
        vec![]
    }
}

impl<Host: FollowupHost> RecordedAnswer<Host> for Answer {
    fn is_valid(&self) -> bool {
        true
    }

    fn original(&self) -> (&DiagnosticEvidenceRef, &NativeReadContext) {
        (&self.read.basis, &self.read.basis_context)
    }

    fn result(&self) -> &DiagnosticCaptureRef {
        &self.read.result
    }

    fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        vec![]
    }

    fn response(&self) -> ReadResponse<'_> {
        ReadResponse { context: &self.read.result_context, state: self.read.source_state, saw_work_at: None }
    }

    fn came_too_late(&self) -> bool {
        false
    }

    fn next_step(&self) -> Option<Message> {
        None
    }

    fn history(&self) -> Vec<Message> {
        vec![]
    }

    fn without_capture(&self) -> Option<Message> {
        None
    }
}

impl<Host, Row: PartialEq> OwnFollowups<Host> for OwnFact<Row>
where
    Host: FollowupHost<Activity = Row, Fact: Lends<Self>, Incident: ShowsSignal<OwnWait>>,
{
    type Proof = Proof;

    fn questions_about(cause: &FollowupCause<'_>) -> CauseQuestions<()> {
        match cause {
            FollowupCause::ClientOutput { .. } => CauseQuestions::Asks(&[()]),
            FollowupCause::LockWait(_)
            | FollowupCause::CurrentWork(_)
            | FollowupCause::UnseenWork(_)
            | FollowupCause::StatementHour { .. } => CauseQuestions::NoQuestion,
        }
    }

    fn nominate((): (), incident: &Host::Incident) -> Option<Proof> {
        incident.own_signal().filter(|_| incident.is_unanswered()).map(|OwnWait| Proof::Wait)
    }

    fn origin((): (), _: &Host::Incident) -> Option<FollowupOrigin<'_>> {
        Some(FollowupOrigin::Continuation)
    }

    fn from_input(
        (): (),
        _: FollowupOrigin<'_>,
        _: &Host::Incident,
        _: &Host::Capture,
        _: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Proof>>> {
        Ok(None)
    }

    fn from_asked(
        (): (),
        _: &Host::Incident,
        _: &ActivityRequestFocus<Host::Activity>,
    ) -> Result<Option<Nomination<Proof>>> {
        Ok(None)
    }

    fn asked(_: &Proof) {}

    /// The host's own fact lends the engine its part, and the row in it is the host's.
    fn matches_original(
        _: &Proof,
        _: (&DiagnosticEvidenceRef, &CollectionTarget),
        _: &Host::Capture,
        record: &Host::Record,
    ) -> bool {
        let watched = record.own_fact().and_then(|fact| fact.lend()).map(|OwnFact::Watched(row)| row);
        watched.is_some_and(|row: &Row| record.activity() == Some(row))
    }

    fn matches_input(
        _: &Proof,
        _: (&DiagnosticEvidenceRef, &Host::Capture, &Host::Record),
        _: &Host::Capture,
        _: &[DiagnosticOriginalRow<'_, Host::Record>],
    ) -> bool {
        false
    }

    fn nominated_by(_: &Proof, _: &Host::Capture, _: &DiagnosticOriginalRow<'_, Host::Record>) -> bool {
        false
    }

    fn fits_incident(_: &Proof, _: &DiagnosticEvidenceRef, incident: &Host::Incident) -> bool {
        incident.own_signal().is_some()
    }

    fn matches_scope(_: &Proof, _: &Host::Fact) -> bool {
        false
    }

    fn keeps(_: &Proof, _: &Host::Record) -> bool {
        true
    }
}

impl<Host, Row: PartialEq> OwnAnswers<Host> for OwnFact<Row>
where
    Host: FollowupHost<Activity = Row, Fact: Lends<Self>, Incident: ShowsSignal<OwnWait>>,
{
    type Answer = Answer;

    fn answer((): (), _: &Proof, read: FreshRead<'_, Host>) -> Result<Answer> {
        Ok(Answer { seconds: read.read.rows.declared(), read: read.read.receipts })
    }

    fn answered(_: &Answer) {}

    fn matches_participant(_: &Answer, _: &Proof) -> bool {
        true
    }

    fn verify_reopened(answer: &Answer, _: &Proof, read: VerifiedRead<'_, Host>, _: bool) -> Result<()> {
        let same = read.rows.declared() == answer.seconds;
        same.then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
    }

    fn continues(
        (): (),
        earlier: &[(&Proof, &Answer)],
        _: &Host::Incident,
        _: &Host::Capture,
        (reference, _): (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Proof>>> {
        Ok(earlier.first().map(|(_, first)| Nomination {
            basis: reference.clone(),
            target: source(1).target,
            proof: Proof::Again { after: first.seconds },
        }))
    }

    fn follows(proof: &Proof, earlier: &[(&Proof, &Answer)]) -> bool {
        match proof {
            Proof::Wait => true,
            Proof::Again { after } => earlier.first().is_some_and(|(_, first)| first.seconds == *after),
        }
    }

    fn is_due(_: &Proof, earlier: &[(&Proof, &Answer)], cooldown_seconds: u32) -> bool {
        earlier.first().is_none_or(|(_, first)| first.seconds >= cooldown_seconds)
    }

    fn input_from<'a>(proof: &Proof, earlier: &'a Answer) -> Option<&'a DiagnosticEvidenceRef> {
        (*proof == Proof::Wait).then_some(&earlier.read.basis)
    }
}

struct Journal;

/// The host's union. The second variant is another engine's.
enum Fact {
    MadeUp(Box<OwnFact<Point>>),
    Another,
}

struct Incident {
    first: DiagnosticEvidenceRef,
    waits: Option<OwnWait>,
    is_answered: bool,
}

impl FollowupHost for Journal {
    type Activity = Point;
    type Capture = Source;
    type Record = Record;
    type Fact = Fact;
    type Condition = Infallible;
    type Runs = Infallible;
    type Incident = Incident;
}

impl Lends<OwnFact<Point>> for Fact {
    fn lend(&self) -> Option<&OwnFact<Point>> {
        if let Self::MadeUp(fact) = self { Some(fact) } else { None }
    }
}

impl ShowsSignal<OwnWait> for Incident {
    fn own_signal(&self) -> Option<&OwnWait> {
        self.waits.as_ref()
    }
}

impl FollowupCapture<Journal> for Source {
    fn read_context(&self) -> Result<NativeReadContext> {
        Err(CollectionStop::InvalidPage.error())
    }

    fn own_condition(&self, _: &Record) -> Option<Infallible> {
        None
    }

    fn incident_history(&self) -> Option<&QueryHistoryDescription> {
        None
    }

    fn found_request(&self, _: &Record) -> Result<Option<FoundRequest<'_, Point>>> {
        Ok(None)
    }

    fn answers_about(&self, _: &DiagnosticEvidenceRef, _: &[DiagnosticOriginalRow<'_, Record>]) -> bool {
        false
    }
}

impl FollowupRecord<Journal> for Record {
    fn activity(&self) -> Option<&Point> {
        None
    }

    fn own_fact(&self) -> Option<&Fact> {
        None
    }

    fn runs(&self) -> Option<&Infallible> {
        None
    }
}

impl FollowupIncident<Journal> for Incident {
    fn first(&self) -> &DiagnosticEvidenceRef {
        &self.first
    }

    fn cause(&self) -> Option<FollowupCause<'_>> {
        None
    }

    fn own_condition(&self) -> Option<&Infallible> {
        None
    }

    fn is_unanswered(&self) -> bool {
        !self.is_answered
    }

    fn is_about(&self, _: &ActivityRequestFocus<Point>) -> bool {
        false
    }

    fn request_in(
        &self,
        _: &Source,
        _: (&DiagnosticEvidenceRef, &ExportedRecord<Record>),
    ) -> Result<Option<ActivityRequestFocus<Point>>> {
        Ok(None)
    }
}

type Own = OwnFact<Point>;

fn original() -> DiagnosticEvidenceRef {
    receipts(&source(1), &[running("7")]).remove(0)
}

fn incident() -> Incident {
    Incident { first: original(), waits: Some(OwnWait), is_answered: false }
}

/// A read of the server that was started at `epoch`, while its database could be written to or not.
fn read_in(epoch: &str, database_writable: bool) -> NativeReadContext {
    let Source { target, mut partition, snapshot, .. } = source(1);
    if let SourcePartition::InstanceLocal { epoch: started, .. } = &mut partition {
        *started = Some(epoch.into());
    }
    NativeReadContext {
        target,
        partition,
        observed_from: snapshot.observed_from,
        observed_until: snapshot.observed_until,
        database_writable: Some(database_writable),
    }
}

/// An answer about the original row, which was read while the first run of the server was a secondary.
fn answer(seconds: u32, result_context: NativeReadContext) -> Answer {
    let basis = original();
    let result = basis.capture_ref();
    let basis_context = read_in("started", false);
    let source_state = SourceState::Collected;
    Answer { seconds, read: SnapshotReceipts { basis, basis_context, result, result_context, source_state } }
}

#[test]
fn a_question_that_goes_on_from_an_answer_needs_that_answer() {
    let (capture, incident) = (source(1), incident());
    let row = Record::export(&capture, &super::activity_fixture::capture("read"), running("7").into()).unwrap();
    let again = |earlier: &[(&Proof, &Answer)]| {
        let found = <Own as OwnAnswers<Journal>>::continues((), earlier, &incident, &capture, (&incident.first, &row));
        found.unwrap().map(|found| found.proof)
    };
    let first = answer(30, read_in("started", false));
    let answered = [(&Proof::Wait, &first)];
    assert_eq!(again(&[]), None);
    let next = again(&answered).unwrap();
    assert_eq!(next, Proof::Again { after: 30 });

    let follows = |proof: &Proof, earlier: &[(&Proof, &Answer)]| <Own as OwnAnswers<Journal>>::follows(proof, earlier);
    assert!(follows(&Proof::Wait, &[]) && follows(&next, &answered));
    assert!(!follows(&next, &[]), "without the answer that it goes on from");
    let other = answer(31, read_in("started", false));
    assert!(!follows(&next, &[(&Proof::Wait, &other)]), "after another answer");

    let is_due = |cooldown| <Own as OwnAnswers<Journal>>::is_due(&next, &answered, cooldown);
    assert!(is_due(30) && !is_due(31));
}

/// Whether the answer spares a question about this original row its own read.
fn is_spared(proof: Proof, basis: &DiagnosticEvidenceRef, earlier: &Answer) -> bool {
    earlier_input::<Journal, Own>(&proof, basis, earlier).is_some()
}

#[test]
fn an_answer_spares_only_a_question_that_starts_from_the_same_row_and_can_use_it() {
    let earlier = answer(30, read_in("started", false));
    assert!(is_spared(Proof::Wait, &original(), &earlier));
    assert!(!is_spared(Proof::Again { after: 30 }, &original(), &earlier), "the engine has no use for it");
    let later = receipts(&source(1), &[running("8")]).remove(0);
    assert!(!is_spared(Proof::Wait, &later, &earlier), "the question starts from another row");
}

#[test]
fn a_question_reads_again_when_the_server_was_started_again_before_the_earlier_answer() {
    assert!(is_spared(Proof::Wait, &original(), &answer(30, read_in("started", false))));
    assert!(!is_spared(Proof::Wait, &original(), &answer(30, read_in("started-again", false))));
}

#[test]
fn a_question_reads_again_when_the_server_got_another_role_before_the_earlier_answer() {
    let mut earlier = answer(30, read_in("started", false));
    earlier.read.basis_context = read_in("started", true);
    assert!(!is_spared(Proof::Wait, &original(), &earlier), "it was the primary when the original was read");
    earlier.read.basis_context.database_writable = None;
    assert!(is_spared(Proof::Wait, &original(), &earlier), "nothing is known against it");
}

#[test]
fn a_host_lends_an_engine_its_own_fact_and_never_another_one() {
    let own = Fact::MadeUp(Box::new(OwnFact::Watched(running("7"))));
    let lent: Option<&Own> = own.lend();
    assert!(lent.is_some_and(|OwnFact::Watched(row)| *row == running("7")));
    assert!(Lends::<Own>::lend(&Fact::Another).is_none());
}

#[test]
fn an_engine_asks_only_about_its_own_signal_and_until_it_has_an_answer() {
    let nominate = |incident: &Incident| <Own as OwnFollowups<Journal>>::nominate((), incident);
    assert_eq!(nominate(&incident()), Some(Proof::Wait));
    assert_eq!(nominate(&Incident { is_answered: true, ..incident() }), None);
    assert_eq!(nominate(&Incident { waits: None, ..incident() }), None);
}
