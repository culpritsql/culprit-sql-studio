use super::*;
use crate::{
    DiagnosticEvidenceRef, NativeRecordIdentity, SourcePartition, TelemetryStream,
    activity::{
        ActivityBlockingFocusResult, ActivityRequestFocus, BlockingClosureDescription, BlockingClosureStatus,
        LockTaker, MissingReason, RequestWork,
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
