//! A proof explains one wait. Each test has two looks at the same session, and asks what is known of which one.
use crate::{
    blocking::made_up_engine::{self, ANYBODY, Point},
    case::{
        Case, JudgedCase, Role, Statement, Status,
        tests::{
            FIRST, LATER, OWN_TRANSACTION, affected, case, edge, from_row, head, job_of, look, native, proven_for,
            responsible, row, seen, with,
        },
    },
};
use culprit_model::{
    NativeIdentity,
    i18n::Message,
    plan::{DefinitionPayload, PayloadUnavailable},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::derived_diagnosis::participants::{
    DerivedNarrowing, DerivedParticipant, DerivedParticipants, DerivedReason, DerivedRelation, DerivedStatement,
    DerivedStatementProof, DerivedStatementSupport, DerivedTransaction, DerivedWaitEdge, DerivedWaitResource,
    DerivedWhen,
};

const RUNNING: DerivedStatementProof = DerivedStatementProof::RunningTask;

/// The two looks can arrive in either order, and each answer can be saved and read again before the next one.
fn both(one: &Case, other: &Case) -> [JudgedCase; 3] {
    let after = |first: DerivedParticipants, later: &Case| {
        let mut case = Case::default();
        case.merge(first).unwrap();
        case.merge(later.participants.clone()).unwrap();
        let judged = case.judge(ANYBODY);
        assert!(judged.participants.is_valid() && judged.participants.allows(judged.verdict.status), "{judged:?}");
        judged
    };
    let saved = serde_json::to_string(&one.clone().judge(ANYBODY).participants).unwrap();
    [
        after(one.participants.clone(), other),
        after(other.participants.clone(), one),
        after(serde_json::from_str(&saved).unwrap(), other),
    ]
}

fn statuses(one: &Case, other: &Case) -> [Status; 3] {
    both(one, other).map(|judged| judged.verdict.status)
}

fn middle(at: &str) -> DerivedParticipant {
    seen("61", Role::IntermediateBlocker, at, Some(true))
}

fn headline(judged: &JudgedCase) -> String {
    judged.verdict.headline.as_ref().map(Message::render).unwrap()
}

#[test]
fn a_proof_from_the_middle_of_a_chain_confirms_nothing_about_the_moment_when_the_session_was_its_head() {
    let unread = Point {
        statement_identity: None,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        ..row("61")
    };
    let first = case([from_row(&unread, Role::HeadBlocker, FIRST, Some(false))]);
    let proven = proven_for(look(LATER), native("statement-61"), RUNNING);
    let later = case([with(middle(LATER), proven.clone())]);
    assert_eq!(first.attribution(), Status::ActorOnly);
    assert_eq!(later.attribution(), Status::Unestablished);
    for judged in both(&first, &later) {
        assert_eq!(judged.verdict.status, Status::ActorOnly);
        let said: Vec<_> = judged.verdict.confidence.reasons.iter().map(|reason| reason.text()).collect();
        assert_eq!(said.len(), 1, "the proof is no reason for this answer: {said:?}");
        // What was proven for the wait right behind it stays proven, with its time.
        assert!(judged.participants.entries[0].statements.contains(&proven));
    }
    // The same proof for the first look confirms it.
    let same = case([with(head("61"), responsible(native("statement-61"), RUNNING))]);
    assert_eq!(statuses(&first, &same), [Status::StatementConfirmed; 3]);
}

fn lock(id: &str) -> ObservedWaitResource {
    ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new(id) }
}

/// A session with an open transaction. `None` if the read couldn't name it.
fn in_transaction(mut entry: DerivedParticipant, id: Option<&str>) -> DerivedParticipant {
    entry.sightings[0].transaction = Some(DerivedTransaction { id: id.map(Into::into), ..Default::default() });
    entry
}

/// Session 75 waited for session 61 and for this thing.
fn waits_for(at: &str, resource: Option<DerivedWaitResource>) -> DerivedWaitEdge {
    DerivedWaitEdge { observed_at: at.into(), resource, ..edge("75", "61", 5) }
}

fn identified(id: &str) -> Option<DerivedWaitResource> {
    Some(DerivedWaitResource::Identified { resource: lock(id) })
}

/// Session 61 is the head and holds up session 75, which waits for `resource`.
fn first_look(transaction: Option<&str>, resource: Option<DerivedWaitResource>) -> Case {
    let mut case = case([in_transaction(head("61"), transaction), affected("75")]);
    case.connect(waits_for(FIRST, resource)).unwrap();
    case
}

fn held(transaction: Option<&str>, resource: Option<&str>) -> DerivedRelation {
    let relation = DerivedRelation { transaction: transaction.map(Into::into), ..look(LATER) };
    match resource {
        Some(id) => relation.holding(lock(id)),
        None => relation,
    }
}

fn narrowed(mut entry: DerivedParticipant, relation: DerivedRelation) -> DerivedParticipant {
    let proven = responsible(native("a"), OWN_TRANSACTION);
    entry.narrowed.push(DerivedNarrowing {
        object: "orders".into(),
        statements: vec![proven.statement().clone()],
        checked: 1,
        shown_by: None,
        relations: vec![relation],
        evidence: vec![made_up_engine::receipt(&row("61"))],
    });
    entry
}

fn supported(entry: DerivedParticipant, relation: DerivedRelation) -> DerivedParticipant {
    entry.supported_in(relation, &DerivedStatementSupport::OwnTransaction)
}

fn proven(entry: DerivedParticipant, relation: DerivedRelation) -> DerivedParticipant {
    with(entry, proven_for(relation, native("s"), OWN_TRANSACTION))
}

/// What a session in the middle of the second look had counts for the first one only if it still was the same thing.
#[test]
fn a_lock_counts_for_another_look_only_in_the_same_transaction_and_on_the_same_thing() {
    type Known = fn(DerivedParticipant, DerivedRelation) -> DerivedParticipant;
    let kinds: [(Known, Status); 3] =
        [(proven, Status::StatementConfirmed), (narrowed, Status::Narrowed), (supported, Status::CandidatesOnly)];
    let kind_only = || Some(DerivedWaitResource::Lock { lock: "PAGE".into() });
    let looks = [
        (first_look(Some("900"), identified("7")), held(Some("900"), Some("7")), true),
        (first_look(Some("901"), identified("7")), held(Some("900"), Some("7")), false),
        (first_look(None, identified("7")), held(Some("900"), Some("7")), false),
        (first_look(None, identified("7")), held(None, Some("7")), false),
        (first_look(Some("900"), identified("7")), held(None, Some("7")), false),
        (first_look(Some("900"), identified("8")), held(Some("900"), Some("7")), false),
        (first_look(Some("900"), kind_only()), held(Some("900"), Some("7")), false),
        (first_look(Some("900"), None), held(Some("900"), None), false),
        (case([in_transaction(head("61"), Some("900"))]), held(Some("900"), Some("7")), false),
    ];
    for (known, status) in kinds {
        for (at, (first, relation, counts)) in looks.iter().enumerate() {
            let later = case([known(in_transaction(middle(LATER), Some("900")), relation.clone())]);
            let expected = if *counts { status } else { Status::ActorOnly };
            assert_eq!(statuses(first, &later), [expected; 3], "row {at} of {status:?}");
        }
    }
}

#[test]
fn a_running_task_counts_for_its_own_look_only() {
    let first = first_look(Some("900"), identified("7"));
    let relation = DerivedRelation { request: row("61").key.request, ..held(Some("900"), Some("7")) };
    let later = case([with(in_transaction(middle(LATER), Some("900")), proven_for(relation, native("s"), RUNNING))]);
    assert_eq!(statuses(&first, &later), [Status::ActorOnly; 3]);
}

#[test]
fn memory_reserved_for_a_statement_counts_as_long_as_the_same_request_runs() {
    let same = row("61").key.request;
    let mut other = same.clone();
    other.as_mut().unwrap().generation = "another".into();
    for (request, counts) in [(same, true), (other, false), (None, false)] {
        let relation = DerivedRelation { request, ..look(LATER) };
        let reserved = proven_for(relation, native("s"), DerivedStatementProof::StatementReservation);
        let mut known = case([seen("61", Role::Contributor, FIRST, None)]);
        known.merge(case([with(seen("61", Role::Contributor, LATER, None), reserved)]).participants).unwrap();
        let entry = &known.participants.entries[0];
        let counted = known.known_at(entry, &DerivedWhen::look(FIRST), Role::Contributor).proven.len();
        assert_eq!(counted, usize::from(counts));
        assert_eq!(known.known_at(entry, &DerivedWhen::look(LATER), Role::Contributor).proven.len(), 1);
    }
}

#[test]
fn a_proof_about_one_thing_does_not_explain_a_wait_for_another_one_at_the_same_moment() {
    let with_waits = |waits: &[Option<DerivedWaitResource>]| {
        let relation = look(FIRST).holding(lock("7"));
        let mut known = case([with(head("61"), proven_for(relation, native("s"), RUNNING)), affected("75")]);
        for resource in waits {
            known.connect(waits_for(FIRST, resource.clone())).unwrap();
        }
        known.judge(ANYBODY)
    };
    let kind = Some(DerivedWaitResource::Lock { lock: "PAGE".into() });
    for waits in [&[identified("7")][..], &[identified("8"), identified("7")], &[None], &[identified("8"), kind]] {
        assert_eq!(with_waits(waits).verdict.status, Status::StatementConfirmed, "{waits:?}");
    }
    // Nobody who waits for it is listed, or only somebody who waits for something else.
    for waits in [&[][..], &[identified("8")]] {
        let judged = with_waits(waits);
        assert_eq!(judged.verdict.status, Status::ActorOnly, "{waits:?}");
        let statements = &judged.participants.get("61").unwrap().statements;
        assert!(statements.iter().all(|known| matches!(known, Statement::Current { .. })), "{statements:?}");
    }
}

/// Otherwise the answer would confirm something that nobody can check any more.
#[test]
fn a_wait_that_has_to_go_takes_the_confirmation_with_it() {
    let waiting = |others: u32| {
        let mut known = first_look(Some("900"), identified("7"));
        known
            .merge(
                case([proven(in_transaction(middle(LATER), Some("900")), held(Some("900"), Some("7")))]).participants,
            )
            .unwrap();
        known.add(seen("70", Role::IntermediateBlocker, FIRST, Some(true))).unwrap();
        for at in 0..others {
            let waiter = known.add(affected(&(1_000 + at).to_string())).unwrap();
            known.connect(edge(&waiter, "70", 60_000)).unwrap();
        }
        known.judge(ANYBODY)
    };
    assert_eq!(waiting(3).verdict.status, Status::StatementConfirmed);
    let cut = waiting(40);
    assert!(cut.participants.get("75").is_none(), "it had waited the shortest");
    assert_eq!(cut.verdict.status, Status::ActorOnly);
    let statements = &cut.participants.get("61").unwrap().statements;
    assert!(statements.iter().all(|known| matches!(known, Statement::Current { .. })), "{statements:?}");
    assert!(cut.participants.is_valid() && cut.participants.allows(cut.verdict.status));
}

#[test]
fn no_proof_confirms_one_member_of_a_ring_against_the_others() {
    let ring = || {
        let member = |id| seen(id, Role::IntermediateBlocker, FIRST, Some(true));
        let mut ring = case([member("61"), member("62")]);
        ring.connect(edge("61", "62", 5)).unwrap();
        ring.connect(edge("62", "61", 5)).unwrap();
        ring
    };
    let in_line = |at| {
        let sql = DefinitionPayload::from_redacted_text("ALTER TABLE orders ADD COLUMN late INT".into());
        let statement = DerivedStatement { identity: Some(native("s")), ..DerivedStatement::new(sql) };
        Statement::InLine { statement, relations: vec![look(at)] }
    };
    for at in [LATER, FIRST] {
        for judged in both(&ring(), &case([with(middle(at), in_line(at))])) {
            assert_eq!(judged.verdict.status, Status::Ring);
            // Which statement each of them waited with is known for the ring, whatever was read first.
            for entry in &judged.participants.entries {
                assert!(entry.statements.iter().any(|known| matches!(known, Statement::InRing { .. })), "{entry:?}");
            }
        }
    }
}

#[test]
fn a_job_is_responsible_only_for_the_look_at_which_its_session_held_up_the_others() {
    let mut first = case([head("61")]);
    first.blame(job_of("61")).unwrap();
    assert_eq!(statuses(&first, &case([middle(LATER)])), [Status::PartConfirmed; 3]);
    // At the first look it was in the middle, and only the second one saw it as the head.
    let mut later = case([middle(FIRST), seen("61", Role::HeadBlocker, LATER, Some(false))]);
    assert!(later.blame(job_of("61")).is_err());
}

#[test]
fn two_proofs_that_name_different_statements_for_one_wait_confirm_neither_and_both_stay() {
    let ran = |id: &str| case([with(head("61"), responsible(native(id), RUNNING))]);
    let disputed = |judged: &JudgedCase| {
        let statements = &judged.participants.entries[0].statements;
        statements.iter().filter(|known| matches!(known, Statement::Disputed { .. })).count()
    };
    for judged in both(&ran("a"), &ran("b")) {
        assert_eq!((judged.verdict.status, disputed(&judged)), (Status::CandidatesOnly, 2));
        let said = judged.limitations.iter().map(Message::render).collect::<Vec<_>>();
        let [said] = &said[..] else { panic!("one sentence for the two of them: {said:?}") };
        let named = ["the statement a", "the statement b"].iter().all(|name| said.contains(name));
        assert!(named && said.contains("Session 61") && said.contains("At most one of them can be right"), "{said}");
        // One of them read again doesn't decide it.
        let mut again = Case::default();
        again.merge(judged.participants).unwrap();
        for judged in both(&again, &ran("a")) {
            assert_eq!((judged.verdict.status, disputed(&judged)), (Status::CandidatesOnly, 2));
        }
    }
    for judged in both(&ran("a"), &ran("a")) {
        assert_eq!((judged.verdict.status, disputed(&judged)), (Status::StatementConfirmed, 0));
        assert!(judged.limitations.is_empty());
    }
}

#[test]
fn proofs_for_two_looks_or_two_things_do_not_contradict_each_other() {
    let ran = |at: &str, id: &str, held: Option<&str>| {
        let relation = held.map_or(look(at), |held| look(at).holding(lock(held)));
        let entry = seen("61", Role::HeadBlocker, at, Some(false));
        let mut look = case([with(entry, proven_for(relation, native(id), RUNNING)), affected("75")]);
        if let Some(held) = held {
            look.connect(waits_for(at, identified(held))).unwrap();
        }
        look
    };
    let disputed = |judged: &JudgedCase| {
        let statements = judged.participants.get("61").unwrap().statements.iter();
        let disputed = statements.filter(|known| matches!(known, Statement::Disputed { .. }));
        disputed.map(|known| known.statement().identity.clone().unwrap()).collect::<Vec<_>>()
    };
    for (one, other) in
        [(ran(FIRST, "a", None), ran(LATER, "b", None)), (ran(FIRST, "a", Some("7")), ran(FIRST, "b", Some("8")))]
    {
        for judged in both(&one, &other) {
            assert_eq!((judged.verdict.status, disputed(&judged)), (Status::StatementConfirmed, vec![]));
        }
    }
    // Nobody knows what the second one is about, so it can be the same thing.
    for judged in both(&ran(FIRST, "a", Some("7")), &ran(FIRST, "b", None)) {
        assert_eq!(judged.verdict.status, Status::CandidatesOnly);
    }
    // The first one is also known for a look at which nothing contradicts it.
    let mut twice = ran(FIRST, "a", None);
    twice.merge(ran(LATER, "a", None).participants).unwrap();
    for judged in both(&twice, &ran(FIRST, "b", None)) {
        assert_eq!(judged.verdict.status, Status::StatementConfirmed);
        let mut disputed = disputed(&judged);
        disputed.sort_by_key(|identity| *identity == native("b"));
        assert_eq!(disputed, [native("a"), native("b")], "for the first look neither is confirmed");
        assert_eq!(judged.limitations.len(), 1, "that the first look is unclear is still said");
    }
}

/// Which one is right was open when both were read, and it doesn't get clear because one of them is no longer saved.
#[test]
fn a_dispute_stays_one_if_the_wait_that_shows_the_other_proof_had_to_go() {
    let ran = |id: &str, resource| {
        let relation = held(Some("900"), Some("7"));
        let mut known = first_look(Some("900"), resource);
        let proven =
            with(in_transaction(middle(LATER), Some("900")), proven_for(relation, native(id), OWN_TRANSACTION));
        known.merge(case([proven]).participants).unwrap();
        known
    };
    let mut both = ran("a", identified("7"));
    both.merge(ran("b", identified("7")).participants).unwrap();
    let mut saved = both.judge(ANYBODY);
    assert_eq!(saved.verdict.status, Status::CandidatesOnly);
    saved.participants.edges.clear();
    let mut again = Case::default();
    again.merge(saved.participants).unwrap();
    again.merge(ran("a", identified("7")).participants).unwrap();
    let judged = again.judge(ANYBODY);
    assert_eq!(judged.verdict.status, Status::CandidatesOnly);
    let statements = &judged.participants.get("61").unwrap().statements;
    let proven = statements.iter().filter(|known| !matches!(known, Statement::Current { .. })).collect::<Vec<_>>();
    assert_eq!(proven.len(), 2, "each of them once: {proven:?}");
    assert!(proven.iter().all(|known| matches!(known, Statement::Disputed { .. })));
}

#[test]
fn a_session_can_do_work_with_several_statements() {
    let worked = |id: &str| responsible(native(id), DerivedStatementProof::MeasuredWork);
    let judged =
        case([with(with(seen("61", Role::Contributor, FIRST, None), worked("a")), worked("b"))]).judge(ANYBODY);
    assert_eq!(judged.verdict.status, Status::StatementConfirmed);
    assert!(judged.limitations.is_empty());
}

#[test]
fn a_reason_for_one_look_stays_beside_the_proof_for_another() {
    let ran = |at, role, waited| seen("61", role, at, waited);
    let reason = |at| Statement::Supported {
        statement: responsible(native("s"), RUNNING).statement().clone(),
        support: vec![DerivedReason { why: DerivedStatementSupport::WritesBlockedObject, relations: vec![look(at)] }],
    };
    let first = case([with(ran(FIRST, Role::HeadBlocker, Some(false)), reason(FIRST))]);
    let later =
        case([with(ran(LATER, Role::IntermediateBlocker, Some(true)), proven_for(look(LATER), native("s"), RUNNING))]);
    assert_eq!(statuses(&first, &later), [Status::CandidatesOnly; 3]);
    // For the same look the proof has the answer, and the reason is no second statement.
    let same = case([with(head("61"), responsible(native("s"), RUNNING))]);
    for judged in both(&first, &same) {
        let named = judged.participants.entries[0].statements.iter();
        assert_eq!(named.filter(|known| known.statement().identity == Some(native("s"))).count(), 1);
        assert_eq!(judged.verdict.status, Status::StatementConfirmed);
    }
}

#[test]
fn the_headline_names_the_head_of_the_time_for_which_most_is_known_with_those_who_waited_then() {
    let mut first = case([head("61"), affected("75"), affected("76"), affected("77")]);
    for waiter in ["75", "76", "77"] {
        first.connect(edge(waiter, "61", 9_000)).unwrap();
    }
    let confirmed = seen("90", Role::HeadBlocker, LATER, Some(false));
    let confirmed = with(confirmed, proven_for(look(LATER), native("s"), RUNNING));
    let mut later = case([confirmed.clone(), seen("80", Role::Affected, LATER, Some(true))]);
    later.connect(DerivedWaitEdge { observed_at: LATER.into(), ..edge("80", "90", 2_000) }).unwrap();
    for judged in both(&first, &later) {
        let said = headline(&judged);
        assert!(said.contains("Session 90 kept 1 request waiting"), "{said}");
        assert!(!said.contains("Session 61"), "{said}");
        assert_eq!(judged.verdict.impact.waiting.as_ref().unwrap().requests, 3, "the whole case had more of them");
    }
    // Those who waited for session 61 say nothing about session 90.
    for judged in both(&first, &case([confirmed])) {
        assert_eq!(headline(&judged), "Others waited for Session 90.");
    }
    // If nobody else was the end, the ones who waited can have been read a little earlier.
    for judged in both(&first, &case([seen("61", Role::HeadBlocker, LATER, Some(false))])) {
        assert!(headline(&judged).contains("Session 61 kept 3 requests waiting"), "{}", headline(&judged));
    }
}
