use super::*;
use crate::{
    DiagnosticEvidenceRef, NativeRecordIdentity, SourcePartition, TelemetryStream,
    activity::{
        ActivityBlockingFocusResult, ActivityRequestFocus, BlockingClosureDescription, BlockingClosureStatus,
        HeldLockMode, LockTaker, MissingReason, RequestWork,
    },
    custody::EvidenceOrigin,
    derived_diagnosis::participants::DerivedUnproven,
};
use AnswerPart::{LockTaker as Taker, Locks, ObjectName, Statements};
use culprit_model::{
    ActivityKey, CaptureIdentity, DatabaseIdentity, EngineId, NativeActivityIdentity, NativeIdentity,
    derived_diagnosis::DerivedLockBasis,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    plan::PayloadUnavailable,
    wait_resources::WaitResourceKind,
};

fn parent() -> DiagnosticEvidenceRef {
    let digest = || "1".repeat(64);
    DiagnosticEvidenceRef {
        capture: CaptureIdentity { observation_id: "poll".into(), revision: None },
        origin: EvidenceOrigin::Capture,
        manifest_sha256: digest().into(),
        source_scope_id: digest(),
        stream: TelemetryStream::ActivityObservations,
        native_key: NativeRecordIdentity::Activity(answer().key),
        batch_id: digest(),
        record_id: digest().into(),
        payload_sha256: digest().into(),
        representation_version: crate::REPRESENTATION_VERSION,
        row_ordinal: 0,
    }
}

fn lock(name: &str) -> ObservedWaitResource {
    ObservedWaitResource { kind: WaitResourceKind::DataLock, native: NativeIdentity::new(name) }
}

fn answer() -> ChainAnswer {
    let session = NativeActivityIdentity { id: "51".into(), generation: "2026-11-13T10:00:00Z".into() };
    ChainAnswer {
        key: ActivityKey { session, request: None, transaction: None },
        ran: None,
        query_hash: None,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        code: None,
        lock: None,
        held: None,
        waited_for: None,
        object_lookup: None,
    }
}

#[test]
fn the_location_and_query_hash_must_both_match_before_an_answer_can_be_reused() {
    let name = |id| WorkName::of(RequestWork::Statement(&NativeIdentity::new(id)), None).unwrap();
    let key = answer().key;
    let work = RecordedWork { key: &key, name: name("statement"), query_hash: Some("first") };
    let mut reply = ChainAnswer { ran: Some(work.name.clone()), ..answer() };
    assert!(!work.answered_by(&reply));
    reply.query_hash = Some("later".into());
    assert!(!work.answered_by(&reply));
    assert!(!work.own_answer(&reply));
    reply.query_hash = Some("first".into());
    assert!(work.own_answer(&reply));
    reply.key.session.id = "another session".into();
    assert!(work.answered_by(&reply));
    assert!(work.allows_shared_text());
    assert!(!work.own_answer(&reply));
    reply.ran = Some(name("another"));
    assert!(!work.answered_by(&reply));
    reply.ran = None;
    assert!(!work.answered_by(&reply));
}

#[test]
fn the_previous_requests_text_stays_with_its_own_session() {
    let name = WorkName::of(RequestWork::Unnamed, Some(("10:00", "10:01"))).unwrap();
    let key = answer().key;
    let previous = RecordedWork { key: &key, name, query_hash: None };
    assert!(!previous.allows_shared_text());
}

fn with_object(name: &str) -> ChainAnswer {
    let object = LockedObject {
        resource: lock("orders"),
        name: name.into(),
        index: None,
        kind: None,
        seen_at: "2026-11-13T11:00:00Z".into(),
    };
    ChainAnswer { waited_for: Some(object), ..answer() }
}

fn with_taker(lock_taker: LockTaker) -> ChainAnswer {
    let held = HeldLock {
        seen_at: "2026-11-13T11:00:00Z".into(),
        transaction: "900".into(),
        resource: lock("orders"),
        mode: None,
    };
    ChainAnswer { lock: Some(lock_taker), held: Some(held), ..answer() }
}

type Said = ActivityBlockingFocusResult<()>;

fn said(answers: Vec<ChainAnswer>, missing: &[(AnswerPart, MissingReason)]) -> Said {
    let engine = EngineId::from_static("made-up");
    ActivityBlockingFocusResult {
        focus: ActivityRequestFocus {
            parent: parent(),
            target: DatabaseIdentity::server(engine, "shop", "made-up.invalid", 1, None).into(),
            partition: SourcePartition::InstanceLocal { member: None, epoch: None },
            database_writable: Some(true),
            source: "blocking".into(),
            epoch: Some("started".into()),
            original_observed_at: "2026-11-13T10:59:59Z".into(),
            original: (),
            statement_identity: None,
        },
        chain: ChainAnswers {
            left_out: 0,
            answers,
            missing: missing.iter().map(|&(part, reason)| MissingPart { part, reason }).collect(),
        },
        binding: FocusedRequestBinding::ParticipantMissing,
        membership: FocusedRequestMembership::NotObserved,
        request_end: BlockingRequestState::NotRead,
        closure: BlockingClosureDescription {
            status: BlockingClosureStatus::NotRead,
            max_lookups: 1,
            max_depth: 1,
            max_participants: 2,
            missing: None,
        },
    }
}

fn reading<T>(said: &[Said], look: impl FnOnce(ChainReads<'_, ()>) -> T) -> T {
    let capture = parent().capture_ref();
    let reads: Vec<_> = said.iter().map(|one| one.read(Vec::new(), "2026-11-13T11:00:00Z", &capture)).collect();
    look(reads.as_slice().into())
}

const LATE: MissingReason = MissingReason::NotInTime;
const DENIED: MissingReason = MissingReason::Refused { code: culprit_model::ErrorCode::PermissionDenied };

#[test]
fn a_part_is_missing_only_if_no_read_brought_it_and_the_latest_reason_counts() {
    let missing = |said: &[Said]| {
        reading(said, |reads| reads.missing().into_iter().map(|one| (one.part, one.reason)).collect::<Vec<_>>())
    };
    let first = said(vec![with_object("dbo.orders")], &[(Statements, LATE), (Taker, LATE)]);
    assert_eq!(missing(std::slice::from_ref(&first)), [(Statements, LATE), (Taker, LATE)]);
    let refused = said(vec![], &[(ObjectName, LATE), (Statements, DENIED)]);
    assert_eq!(missing(&[first.clone(), refused.clone()]), [(Taker, LATE), (Statements, DENIED)], "the name was there");
    let taker = with_taker(LockTaker::Unknown { reason: DerivedUnproven::StatementChanged });
    assert_eq!(
        missing(&[first, refused, said(vec![taker], &[])]),
        [(Statements, DENIED)],
        "it was asked, and says why"
    );
    let chain = said(vec![], &[(Locks, LATE)]);
    let whole = Said { membership: FocusedRequestMembership::Observed, ..said(vec![], &[]) };
    assert_eq!(missing(&[chain.clone(), whole]), []);
    assert_eq!(missing(&[chain, said(vec![], &[])]), [(Locks, LATE)], "the sessions were gone by then");
}

#[test]
fn the_earliest_name_of_a_lock_counts_and_a_later_read_can_still_show_who_took_it() {
    let unknown = LockTaker::Unknown { reason: DerivedUnproven::StatementChanged };
    let proven = LockTaker::Statement { basis: DerivedLockBasis::ServerListed };
    let first = said(vec![with_object("dbo.orders"), with_taker(unknown)], &[]);
    let later = said(vec![with_object("dbo.renamed"), with_taker(proven)], &[]);
    reading(&[first.clone(), later], |reads| {
        assert_eq!(reads.object_behind(&lock("orders")).unwrap().name, "dbo.orders");
        assert!(reads.object_behind(&lock("another")).is_none());
        assert!(reads.names_taker_of(&lock("orders")) && !reads.names_taker_of(&lock("another")));
    });
    reading(&[first], |reads| assert!(!reads.names_taker_of(&lock("orders"))));
}

/// A case shows one text for its request. Its own session's text is the best, and then the one of a session that ran the
/// same statement.
#[test]
fn the_text_of_a_request_is_its_own_or_of_the_same_work_of_another_session() {
    use crate::activity::focused_requests::{Point, named_request};
    let asked = named_request(true);
    let text =
        |sql: &str| DefinitionPayload::sql_with_grammar(sql, culprit_model::test_support::profile::PROFILE.grammar);
    let row = &asked.original;
    let same_work = |session: &str, sql: Option<&str>| {
        let mut other =
            ChainAnswer { ran: row.work_name(), query_hash: row.query_hash.clone(), key: row.key.clone(), ..answer() };
        other.key.session.id = session.into();
        other.statement = sql.map_or(answer().statement, text);
        other
    };
    let shown = |answers: Vec<ChainAnswer>, rows: Vec<&Point>| {
        let said = ChainAnswers { left_out: 0, answers, missing: vec![] };
        let capture = parent().capture_ref();
        let read_at = "2026-11-13T11:00:00Z";
        let read = ChainRead { said: &said, focus: &asked, saw_the_chain: true, rows, read_at, capture: &capture };
        read.text_of(row).map(|found| found.statement.clone())
    };
    let (own, other) = (same_work("42", Some("SELECT 1 FROM own")), same_work("43", Some("SELECT 1 FROM other")));
    let silent = same_work("42", None);
    assert_eq!(shown(vec![], vec![]), None);
    assert_eq!(shown(vec![other.clone(), own.clone()], vec![]), Some(own.statement.clone()));
    assert_eq!(shown(vec![silent.clone(), other.clone()], vec![]), Some(other.statement.clone()), "it did the same");
    let mut in_the_list = row.clone();
    in_the_list.statement = text("SELECT 1 FROM listed");
    assert_eq!(shown(vec![other, silent], vec![&in_the_list]), Some(in_the_list.statement.clone()));
}

/// The case gives the command to a person, who would run it for a name that is already there.
#[test]
fn a_name_is_looked_up_only_for_a_session_whose_object_no_read_named() {
    let lookup = NameLookup { command: "SELECT 1".into(), permission: "VIEW DEFINITION".into() };
    let of = |session: &str, answer: ChainAnswer| {
        let mut answer = answer;
        answer.key.session.id = session.into();
        answer
    };
    let by_hand = || ChainAnswer { object_lookup: Some(lookup.clone()), ..answer() };
    let first = said(vec![of("51", by_hand()), of("52", by_hand())], &[]);
    let asked = |reads: &[Said]| {
        reading(reads, |reads| reads.unnamed_object().map(|(session, lookup)| (session.id.clone(), lookup.clone())))
    };
    assert_eq!(asked(&[said(vec![of("51", answer())], &[])]), None);
    assert_eq!(asked(std::slice::from_ref(&first)), Some(("51".into(), lookup.clone())));
    let named = |session: &str| said(vec![of(session, with_object("dbo.orders"))], &[]);
    assert_eq!(asked(&[first.clone(), named("51")]), Some(("52".into(), lookup.clone())), "a later read named it");
    assert_eq!(asked(&[first, named("51"), named("52")]), None);
}

/// The case says that somebody is altering the object, so the lock of another object can't count.
#[test]
fn an_object_is_being_changed_if_one_of_those_who_had_this_lock_changed_it() {
    let holds = |name: &str, changes_object: Option<bool>| {
        let mode = changes_object.map(|changes_object| HeldLockMode { native: "mode".into(), changes_object });
        let held =
            HeldLock { seen_at: "2026-11-13T11:00:00Z".into(), transaction: "900".into(), resource: lock(name), mode };
        ChainAnswer { held: Some(held), ..answer() }
    };
    let changed =
        |answers: Vec<ChainAnswer>| reading(&[said(answers, &[])], |reads| reads.is_being_changed(&lock("orders")));
    assert_eq!(changed(vec![holds("orders", None)]), None, "nobody listed the locks");
    assert_eq!(changed(vec![holds("another", Some(true))]), None);
    assert_eq!(changed(vec![holds("orders", Some(false)), holds("another", Some(true))]), Some(false));
    assert_eq!(changed(vec![holds("orders", Some(false)), holds("orders", Some(true))]), Some(true));
}

/// A case says who took a lock with the read that proves it, and otherwise why nobody knows.
#[test]
fn a_row_has_the_read_that_names_who_took_its_lock_and_the_lock_that_was_asked_for() {
    use crate::activity::focused_requests::named_request;
    let asked = named_request(true);
    let row = &asked.original;
    let unknown = LockTaker::Unknown { reason: DerivedUnproven::StatementChanged };
    let proven = LockTaker::Statement { basis: DerivedLockBasis::ServerListed };
    let about = |lock_taker: Option<LockTaker>, held: Option<(&str, bool)>| {
        let held = held.map(|(resource, has_mode)| HeldLock {
            seen_at: "2026-11-13T11:00:00Z".into(),
            transaction: "900".into(),
            resource: lock(resource),
            mode: has_mode.then(|| HeldLockMode { native: "X".into(), changes_object: false }),
        });
        let (ran, query_hash) = (row.work_name(), row.query_hash.clone());
        let answer = ChainAnswer { key: row.key.clone(), ran, query_hash, lock: lock_taker, held, ..answer() };
        ChainAnswers { left_out: 0, answers: vec![answer], missing: vec![] }
    };
    let said = [
        about(None, Some(("another", true))),
        about(Some(unknown.clone()), Some(("orders", false))),
        about(Some(proven.clone()), Some(("orders", true))),
    ];
    let capture = parent().capture_ref();
    let looks = ["11:00", "11:01", "11:02"];
    let reads = said.iter().zip(looks).map(|(said, read_at)| ChainRead {
        said,
        focus: &asked,
        saw_the_chain: true,
        rows: vec![],
        read_at,
        capture: &capture,
    });
    let reads = reads.collect::<Vec<_>>();
    let taker = |reads: &[ChainRead<'_, _>]| {
        ChainReads::from(reads)
            .lock_of(row)
            .map(|(answer, read)| (answer.lock.clone().unwrap(), read.read_at.to_owned()))
    };
    assert_eq!(taker(&reads[..1]), None, "nobody asked who took it");
    assert_eq!(taker(&reads[..2]), Some((unknown, "11:01".to_owned())));
    assert_eq!(taker(&reads), Some((proven, "11:02".to_owned())));
    let held = |resource| ChainReads::from(reads.as_slice()).held_by(row, &lock(resource)).cloned();
    assert_eq!(held("orders"), said[2].answers[0].held, "the read before doesn't say how");
    assert_eq!((held("another"), held("nothing")), (said[0].answers[0].held.clone(), None));
}

/// The collector tries again only if the time ran out. A part that was refused would be refused each time.
#[test]
fn answers_are_whole_if_they_are_valid_and_name_each_missing_part_once() {
    let answers = |answers: Vec<ChainAnswer>, missing: &[(AnswerPart, MissingReason)]| said(answers, missing).chain;
    assert!(answers(vec![], &[]).is_empty() && !answers(vec![answer()], &[]).is_empty());
    assert!(answers(vec![], &[(Locks, DENIED), (Taker, LATE)]).ran_out_of_time());
    assert!(!answers(vec![], &[(Locks, DENIED)]).ran_out_of_time(), "another try would be refused, too");
    let nameless = ChainAnswer { query_hash: Some(String::new()), ..answer() };
    assert!(answers(vec![answer()], &[(Locks, LATE)]).is_valid());
    assert!(!answers(vec![nameless], &[(Locks, LATE)]).is_valid());
    assert!(!answers(vec![answer()], &[(Locks, LATE), (Locks, DENIED)]).is_valid());
}
