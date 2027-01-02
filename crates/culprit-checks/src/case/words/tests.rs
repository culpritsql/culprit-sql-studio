use super::*;
use crate::{
    blocking::made_up_engine::{self, Point, request},
    case::{
        Case,
        tests::{case, part},
    },
};
use culprit_check_kit::test_support::unsorted_in;
use culprit_model::{
    ActivityKey, NativeIdentity, NativePlanIdentity, SharedResourceKind,
    derived_diagnosis::{DerivedTransactionStart, DerivedWaitBasis, PreparedTransaction},
    error::{DeclaredRight, SourceRefusal},
    error_detail::CollectionStop,
    identity::NativeActivityIdentity,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
    workload::share::{ShareOf, StorageUse, WorkMeasure},
};
use culprit_protocol::{
    DiagnosticEvidenceRef, TransactionWaitOwner, UnknownWaitOwner,
    activity::{CodeContent, CodeIdentity, CodePhase, CountedWaiters, RequestCode},
    derived_diagnosis::participants::{
        DerivedEarlierText, DerivedHistoryPlan, DerivedHolding, DerivedInnerLock, DerivedReason, DerivedSightingWait,
        DerivedSmallHolders, DerivedStatement, DerivedStatementIdentity, DerivedTransaction, DerivedWaitCount,
        HeldAmount, HeldUnit, ResponsibleStatement,
    },
};
use std::collections::BTreeSet;

const AT: &str = "2026-11-13T11:00:00Z";
const LATER: &str = "2026-11-13T11:01:00Z";

fn seen(actor: Option<DerivedActor>, roles: impl IntoIterator<Item = Role>) -> DerivedParticipant {
    DerivedParticipant::new(actor, DerivedWhen::look(AT), roles)
}

fn relations() -> Vec<DerivedRelation> {
    vec![DerivedRelation::at(DerivedWhen::look(AT))]
}

fn key(id: &str) -> ActivityKey {
    ActivityKey {
        session: NativeActivityIdentity { id: id.into(), generation: format!("login-{id}") },
        request: None,
        transaction: None,
    }
}

fn receipt() -> DiagnosticEvidenceRef {
    receipt_of("61")
}

/// A row names one session, so each session has a row of its own.
fn receipt_of(id: &str) -> DiagnosticEvidenceRef {
    made_up_engine::receipt(&Point { key: key(id), ..request(id) })
}

fn said(messages: &[Message]) -> String {
    messages.iter().map(Message::render).collect::<Vec<_>>().join(" ")
}

/// Every meaning has a sentence of its own, and no name is missing in it.
fn all_differ(sentences: impl IntoIterator<Item = Message>) -> Vec<String> {
    let all: Vec<String> = sentences.into_iter().map(|sentence| sentence.render()).collect();
    assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), all.len(), "{all:#?}");
    assert!(all.iter().all(|text| !text.is_empty() && !text.contains(['{', '}'])), "{all:#?}");
    all
}

fn query(id: &str) -> NativeQueryIdentity {
    NativeQueryIdentity { query_id: id.into(), qualifiers: Default::default() }
}

fn page(id: &str) -> ObservedWaitResource {
    ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new(id) }
}

#[test]
fn every_status_and_every_role_has_a_sentence_of_its_own() {
    let statuses = all_differ(
        [
            Status::Unestablished,
            Status::ActorOnly,
            Status::Ring,
            Status::CandidatesOnly,
            Status::Narrowed,
            Status::PartConfirmed,
            Status::StatementConfirmed,
        ]
        .map(status),
    );
    assert_eq!(statuses[6], "The responsible statement is known.");
    let roles = [
        Role::Affected,
        Role::Ended,
        Role::IntermediateBlocker,
        Role::HeadBlocker,
        Role::LastKnownBlocker,
        Role::Holder,
        Role::Contributor,
        Role::Context,
    ];
    all_differ(roles.map(role_message));
    let mut both = seen(None, [Role::Affected, Role::Holder]);
    assert_eq!(said(&part_in_case(&both)), "It waited, failed or was slow. It had what the others needed.");
    let unseen = [
        DerivedUnseen::NotVisible,
        DerivedUnseen::NotListed,
        DerivedUnseen::OnNode { node: "node-2".into() },
        DerivedUnseen::NoSessionShowsIt,
        DerivedUnseen::Prepared(PreparedTransaction::named("'order-7'".into(), ["END WELL", "END BADLY"])),
        DerivedUnseen::Prepared(PreparedTransaction::NotAsked),
        DerivedUnseen::Prepared(PreparedTransaction::NotTold),
        DerivedUnseen::Prepared(PreparedTransaction::OneOfSeveral),
        DerivedUnseen::Prepared(PreparedTransaction::Ended),
        DerivedUnseen::Withheld { user: Some("payroll".into()), application: None },
        DerivedUnseen::SessionNotKnown,
    ];
    let unseen = all_differ(unseen.map(|reason| {
        both.unseen = Some(reason);
        let words = part_in_case(&both);
        assert_eq!(words.len(), 3);
        words[2].clone()
    }));
    assert!(unseen[2].contains("a session on node node-2"), "{}", unseen[2]);
    assert!(unseen[4].contains("Then run END WELL 'order-7' or END BADLY 'order-7'."), "{}", unseen[4]);
    assert!(unseen[9].contains("an unknown application and login payroll, but"), "{}", unseen[9]);
    assert!(unseen[10].contains("knows the transaction, but not the session"), "{}", unseen[10]);
}

#[test]
fn a_part_that_it_had_at_one_time_only_is_told_with_that_time() {
    let part = |one: &[Role], other: &[Role]| {
        let mut entry = seen(None, one.iter().copied());
        entry.roles.extend(DerivedParticipant::new(None, DerivedWhen::look(LATER), other.iter().copied()).roles);
        let whens = [AT, LATER].map(|at| said(&[seen_at([&DerivedWhen::look(at)])]));
        let words = part_in_case(&entry).iter().map(Message::render).collect::<Vec<_>>();
        words.iter().map(|text| whens.iter().position(|when| when == text)).collect::<Vec<_>>()
    };
    let (first, later) = (Some(0), Some(1));
    // None is the sentence of a role.
    assert_eq!(part(&[Role::HeadBlocker], &[Role::HeadBlocker]), [None], "nothing changed");
    assert_eq!(part(&[Role::HeadBlocker], &[Role::IntermediateBlocker]), [None, later, None, first]);
    assert_eq!(part(&[Role::Affected, Role::HeadBlocker], &[Role::Affected]), [None, None, first]);
}

#[test]
fn a_missing_proof_names_its_time_if_there_was_more_than_one_look() {
    let mut entry = seen(None, [Role::HeadBlocker]).unproven_because(DerivedUnproven::Ended);
    let ended = unproven(&DerivedUnproven::Ended);
    assert_eq!(gaps(&entry), [vec![ended.clone()]]);
    entry.roles.extend(DerivedParticipant::new(None, DerivedWhen::look(LATER), [Role::HeadBlocker]).roles);
    assert_eq!(gaps(&entry), [vec![ended, seen_at([&DerivedWhen::look(AT)])]]);
}

#[test]
fn times_are_told_in_order_and_once() {
    let (first, later) = (DerivedWhen::look(AT), DerivedWhen::look(LATER));
    let hour = DerivedWhen::measured("2026-11-13T10:00:00Z", "2026-11-13T10:59:00Z").unwrap();
    assert_eq!(seen_at([&later, &first, &later, &hour]), seen_at([&hour, &first, &later]));
    assert_ne!(seen_at([&later]), seen_at([&first]));
    let unknown = said(&[seen_at([&DerivedWhen::Unknown])]);
    assert_eq!(unknown, "That was at a time that isn't known.");
}

#[test]
fn a_participant_is_called_by_what_the_server_knows_of_it() {
    let called = |actor| who(&seen(actor, [Role::Affected])).render();
    let owner = |owner| called(Some(DerivedActor::WaitOwner(owner)));
    let transaction = |kind| owner(ActivityWaitOwner::Transaction { native_id: "902".into(), owner: kind });
    assert_eq!(called(Some(DerivedActor::Activity(key("61")))), "Session 61");
    assert_eq!(owner(ActivityWaitOwner::Session { id: "62".into(), generation: None }), "Session 62");
    assert_eq!(transaction(TransactionWaitOwner::Active), "Transaction 902");
    assert_eq!(transaction(TransactionWaitOwner::Prepared), "Prepared transaction");
    let shared = DerivedActor::Shared {
        member_id: digest(b"server"),
        member_kind: SharedResourceKind::Instance,
        key: key("63"),
    };
    let shared = called(Some(shared));
    assert!(shared.contains("63") && shared.contains("whole server"), "{shared}");
    assert!(!called(None).contains("Session"));
}

#[test]
fn a_statement_says_what_its_sql_may_be_used_for() {
    let ran = DerivedStatement {
        observed_at: Some(AT.into()),
        ..DerivedStatement::new(DefinitionPayload::from_redacted_text("SELECT total FROM orders".into()))
    };
    let text = DefinitionPayload::from_redacted_text("SET NOCOUNT ON; UPDATE orders SET n = ?".into());
    let batch = DerivedStatement {
        sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::SeveralStatements },
        code: Some(RequestCode {
            identity: CodeIdentity::new(NativeIdentity::new("0x0c")),
            content: CodeContent::Batch { text },
            phase: CodePhase::Unknown,
        }),
        ..ran.clone()
    };
    let of = seen(None, [Role::Holder]);
    let supported = |why: DerivedStatementSupport| {
        let support = vec![DerivedReason { why, relations: relations() }];
        said(&statement(&Statement::Supported { statement: ran.clone(), support }, &of))
    };
    let used = |work| DerivedStatementSupport::UsedStorage { used: StorageUse { work, own: 2_048.0, listed: 4_096.0 } };
    let supports = [
        DerivedStatementSupport::WritesBlockedObject,
        DerivedStatementSupport::OwnTransaction,
        DerivedStatementSupport::InRequest,
        DerivedStatementSupport::InLastRequest { basis: DerivedLockBasis::ServerListed },
        DerivedStatementSupport::InLastRequest { basis: DerivedLockBasis::ConcludedFromTransaction },
        DerivedStatementSupport::SeenOnObject { observed_at: AT.into(), evidence: vec![receipt()] },
        DerivedStatementSupport::LastRequestChangesObject,
        DerivedStatementSupport::HeldScarceResource,
        DerivedStatementSupport::WritesLog,
        DerivedStatementSupport::WritesLogAlone,
        DerivedStatementSupport::OwnPlan,
        DerivedStatementSupport::MeasuredWork,
        DerivedStatementSupport::ChangedMostRows { rows: Counter::new(9_000), of_all: Counter::new(12_000) },
        DerivedStatementSupport::FoundByCheck,
        used(StorageWork::PagesRead),
        used(StorageWork::LogBytes),
    ];
    let supports = all_differ(supports.map(|reason| Message::from(supported(reason))));
    assert!(supports.iter().all(|text| text.starts_with("This statement may be responsible. ")), "{supports:#?}");
    assert!(supports[5].contains(AT));
    let read = "It read 2.0K pages from storage in this time. All listed statements together read 4.1K.";
    let wrote = "It wrote 2.0 KB to the log in this time. All listed statements together wrote 4.0 KB.";
    assert!(supports[14].contains(read) && supports[15].contains(wrote), "{supports:#?}");
    let changed = "It changed 9.0K of the 12K rows that the statements of this database changed in this time.";
    assert!(supports[12].contains(changed), "{}", supports[12]);

    let proven = |proof: DerivedStatementProof| {
        let identity = DerivedStatementIdentity::Native(NativeIdentity::new("0xab"));
        let relations = relations().into_iter().map(|relation| relation.said_in(&receipt().capture_ref())).collect();
        ResponsibleStatement::new(identity, ran.clone(), relations, proof, vec![receipt()]).unwrap()
    };
    let responsible =
        |proof: DerivedStatementProof| said(&statement(&Statement::Responsible { statement: proven(proof) }, &of));
    let proofs = [
        DerivedStatementProof::MeasuredWork,
        DerivedStatementProof::RunningTask,
        DerivedStatementProof::StatementReservation,
        DerivedStatementProof::StatementTransaction { basis: DerivedLockBasis::ServerListed },
        DerivedStatementProof::StatementTransaction { basis: DerivedLockBasis::ConcludedFromTransaction },
        DerivedStatementProof::AskedForIt,
    ];
    let proofs = all_differ(proofs.map(|proof| Message::from(responsible(proof))));
    let [work, others @ ..] = &proofs[..] else { panic!("{proofs:?}") };
    let own = "This statement is responsible for this work, which the server measured.";
    assert!(work.starts_with(own), "the server measured nobody who had to wait: {work}");
    assert!(others.iter().all(|text| text.starts_with("This statement is responsible. ")), "{proofs:#?}");
    let when = said(&[seen_at([&DerivedWhen::look(AT)])]);
    assert!(when.contains("2026") && proofs.iter().chain(&supports).all(|text| text.ends_with(&when)), "{when}");

    let context = [
        Statement::Suffered { statement: ran.clone() },
        Statement::Current { statement: ran.clone() },
        Statement::Previous { statement: ran.clone() },
        Statement::InLine { statement: ran.clone(), relations: relations() },
        Statement::InRing { statement: ran, relations: relations() },
        Statement::InRing { statement: batch, relations: relations() },
    ];
    let context = all_differ(context.iter().map(|known| Message::from(said(&statement(known, &of)))));
    assert!(context[..3].iter().all(|text| !text.contains("is responsible")), "{context:#?}");
    let in_line =
        "This statement waited itself, and the others stood in line behind it. That doesn't make it responsible.";
    assert!(context[3].starts_with(in_line) && context[3].ends_with(&when), "{}", context[3]);
    let (what, how) = ("waited for something that another one had", "None of them alone is responsible.");
    let ends = |text: &String| {
        text.contains(what) && text.to_lowercase().contains(&how.to_lowercase()) && text.ends_with(&when)
    };
    assert!(context[4..].iter().all(ends), "{context:#?}");
}

#[test]
fn each_of_those_who_waited_for_each_other_says_what_it_waited_with_and_nobody_is_blamed() {
    let member = |id: &str, sql: Option<&str>, was_ended| ListedMember {
        actor: Some(DerivedActor::Activity(key(id))),
        sql: sql.map(Into::into),
        is_only_a_batch: false,
        was_ended,
    };
    let told = |member: &ListedMember| said(&member_of_ring(member));
    assert_eq!(
        told(&member("82", Some("UPDATE a SET n = ?"), true)),
        "Session 82 waited with this statement. The server ended it so that the others could go on."
    );
    assert_eq!(told(&member("81", Some("UPDATE b SET n = ?"), false)), "Session 81 waited with this statement.");
    assert_eq!(told(&member("83", None, false)), "Session 83 waited too. The text of its statement isn't known.");
    let batch =
        ListedMember { is_only_a_batch: true, ..member("84", Some("SET NOCOUNT ON; UPDATE c SET n = ?"), false) };
    assert_eq!(told(&batch), "Session 84 waited in this batch. Which of its statements waited isn't known.");
    let more = |count| more_in_ring(count).as_ref().map(Message::render);
    assert_eq!(more(0), None);
    assert_eq!(more(1).unwrap(), "And 1 more waited in the same circle.");
    assert_eq!(more(3).unwrap(), "And 3 more waited in the same circle.");
}

/// "These two statements waited for each other" is only true if both are known to have been in this ring. One that the
/// session had in an earlier ring, or without a text, isn't.
#[test]
fn a_ring_is_one_of_statements_only_if_each_is_known_for_that_moment() {
    let member = |id: &str, sql: DefinitionPayload, at: &str| {
        let mut member = seen(Some(DerivedActor::Activity(key(id))), [Role::IntermediateBlocker]);
        let relations = vec![DerivedRelation::at(DerivedWhen::look(at))];
        member.statements.push(Statement::InRing { statement: DerivedStatement::new(sql), relations });
        member
    };
    let known = || DefinitionPayload::from_redacted_text("UPDATE a SET n = ?".into());
    let missing = || DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    let first = member("81", known(), AT);
    let told = |other: DerivedParticipant| {
        ring(&[&first, &other], &DerivedWhen::look(AT), MessageValue::name("Session 81 and Session 82")).render()
    };
    let of_statements = "These two statements waited for each other";
    let of_sessions = "Two sessions waited for each other";
    assert!(told(member("82", known(), AT)).starts_with(of_statements));
    assert!(told(member("82", known(), LATER)).starts_with(of_sessions));
    assert!(told(member("82", missing(), AT)).starts_with(of_sessions));
}

/// Beside the sessions themselves, "nobody knows who" would only repeat what everybody sees.
#[test]
fn a_short_answer_says_nothing_if_the_case_names_nobody() {
    let short = |case: Case| {
        let judged = case.judge(made_up_engine::ANYBODY);
        in_short(&DerivedCase::new(judged.verdict, Vec::new(), judged.participants))
    };
    assert_eq!(short(Case::default()), []);
    let session = seen(Some(DerivedActor::Activity(key("75"))), [Role::Affected]);
    assert!(!short(case([session])).is_empty());
    let mut limit = Case::default();
    limit.blame(part(DerivedPartKind::ServiceLimit, DerivedPartProof::ReachedLimit)).unwrap();
    assert!(said(&short(limit)).contains("nightly"));
}

/// Otherwise nobody can find the other statement among all those that a session ran.
#[test]
fn a_dispute_names_both_statements_and_says_that_only_one_proof_can_be_right() {
    let native = |id: &str| DerivedStatementIdentity::Native(NativeIdentity::new(id));
    let exact = |id: &str| DerivedHistoryMatch::Exact { query: query(id), plans: vec![], evidence: vec![receipt()] };
    let statement = |identity: DerivedStatementIdentity, hash: Option<&str>, history| {
        let sql = DefinitionPayload::from_redacted_text("UPDATE orders SET state = ?".into());
        let ran = DerivedStatement { query_hash: hash.map(Into::into), history, ..DerivedStatement::new(sql) };
        let proof = DerivedStatementProof::RunningTask;
        ResponsibleStatement::new(identity, ran, relations(), proof, vec![receipt()]).unwrap()
    };
    let named = [
        (statement(native("0xa1"), Some("0x0A"), Some(exact("812"))), "query 812"),
        (statement(native("0xa2"), Some("0x0B"), None), "the statement with hash 0x0B"),
        (statement(native("0xa3"), None, None), "the statement 0xa3"),
    ];
    let mut session = seen(Some(DerivedActor::Activity(key("61"))), [Role::Holder]);
    session.statements = named.iter().map(|(one, _)| Statement::Responsible { statement: one.clone() }).collect();
    for (at, (one, name)) in named.iter().enumerate() {
        let (other, rival) = &named[(at + 1) % named.len()];
        let against = vec![other.statement().identity.clone().unwrap()];
        let told = said(&super::statement(&Statement::Disputed { statement: one.clone(), against }, &session));
        assert!(told.contains(&format!("A proof names it, {name}, and another proof names {rival} for")), "{told}");
        assert!(told.contains("At most one of them can be right.") && !told.contains("is responsible"), "{told}");
    }
    assert_eq!(super::named(&session, &native("0xff")).render(), "another statement");
}

#[test]
fn every_reason_for_an_unproven_statement_has_a_sentence_of_its_own() {
    let reasons = [
        DerivedUnproven::StatementChanged,
        DerivedUnproven::Ended,
        DerivedUnproven::WaitEnded,
        DerivedUnproven::EarlierStatements,
        DerivedUnproven::NotOfTheStatement,
        DerivedUnproven::AnotherHolderPossible,
        DerivedUnproven::NoCurrentStatement,
        DerivedUnproven::Indistinguishable,
        DerivedUnproven::Refused {
            refusal: SourceRefusal::missing_right(&[DeclaredRight::everywhere("VIEW DATABASE STATE")]),
        },
        DerivedUnproven::QueuedBehindAnother,
        DerivedUnproven::AnswerIncomplete,
        DerivedUnproven::NotAsked,
        DerivedUnproven::UntestedLock { native_kind: "METADATA".into() },
        DerivedUnproven::UntestedSituation { native_kind: "several requests".into() },
        DerivedUnproven::ReadStopped { stop: CollectionStop::TimedOut },
        DerivedUnproven::StartNotShown,
        DerivedUnproven::InsideAnotherStatement,
    ];
    let said = all_differ(reasons.iter().map(unproven));
    assert!(said[8].contains("VIEW DATABASE STATE"), "the right that would confirm it: {}", said[8]);
    assert!(said[12].contains("METADATA") && said[13].contains("several requests"));
    let few = |checked| {
        let object = "sales.orders".into();
        let (statements, relations) = (vec![], relations());
        narrowed(&DerivedNarrowing { object, statements, checked, shown_by: None, relations, evidence: vec![] })
            .render()
    };
    assert!(few(1).contains("sales.orders") && few(1).ends_with("1 statement was checked."), "{}", few(1));
    assert!(few(2).ends_with("2 statements were checked."), "{}", few(2));
}

#[test]
fn the_query_history_says_how_sure_a_match_is() {
    let evidence = vec![receipt()];
    let plan = |id: &str, link| DerivedHistoryPlan {
        identity: NativePlanIdentity { plan_id: id.into(), query: query("812"), qualifiers: Default::default() },
        plan_hash: None,
        link,
    };
    let plans = vec![plan("31", DerivedPlanLink::Running), plan("32", DerivedPlanLink::Historical)];
    let found = [
        DerivedHistoryMatch::NoMatch { captures: vec![] },
        DerivedHistoryMatch::Ambiguous {
            queries: vec![query("811"), query("812")],
            omitted_queries: 0,
            evidence: evidence.clone(),
        },
        DerivedHistoryMatch::Family {
            queries: vec![query("811"), query("812")],
            omitted_queries: 0,
            evidence: evidence.clone(),
        },
        DerivedHistoryMatch::Exact { query: query("812"), plans, evidence },
    ];
    for (more, expected) in [(1, "1 more query fits and isn't listed."), (12, "12 more queries fit and aren't listed.")]
    {
        for mut found in found[1..3].iter().cloned() {
            if let DerivedHistoryMatch::Ambiguous { omitted_queries, .. }
            | DerivedHistoryMatch::Family { omitted_queries, .. } = &mut found
            {
                *omitted_queries = more;
            }
            let words = in_history(&found);
            assert_eq!((words.len(), words[1].render().as_str()), (2, expected));
        }
    }
    for sentence in found.iter().flat_map(in_history) {
        assert_eq!(unsorted_in(&sentence), Vec::<String>::new(), "a masked case names its queries and plans");
    }
    let said = all_differ(found.iter().map(|found| Message::from(said(&in_history(found)))));
    assert!(said[1].contains("811 and 812") && said[2].contains("811 and 812"), "{said:#?}");
    assert!(said[3].starts_with("It is query 812 of the query history. It was running with plan 31. "), "{}", said[3]);
    assert!(said[3].contains("plan 32 for it. Whether it ran with that plan"), "{}", said[3]);
}

#[test]
fn a_moment_names_the_state_the_database_and_what_was_waited_for() {
    let mut seen = DerivedSighting {
        observed_at: AT.into(),
        waited: None,
        state: None,
        native_state: None,
        command: None,
        database: None,
        elapsed_ms: None,
        last_request_started_ms: None,
        last_request_ended_ms: None,
        logged_in_ms: None,
        reserved_memory_bytes: None,
        held: None,
        wait: None,
        waiters: None,
        transaction: Some(DerivedTransaction {
            began: Some(DerivedTransactionStart::BeforeRequest),
            ..Default::default()
        }),
        evidence: receipt(),
    };
    let states = [
        None,
        Some(DerivedSessionState::Running),
        Some(DerivedSessionState::Waiting),
        Some(DerivedSessionState::Committing),
        Some(DerivedSessionState::TransactionRequest),
        Some(DerivedSessionState::Idle),
        Some(DerivedSessionState::IdleInTransaction),
    ];
    let said_of = |seen: &DerivedSighting| said(&sighting(seen));
    let states = all_differ(states.map(|state| {
        seen.state = state;
        Message::from(said_of(&seen))
    }));
    assert!(states.iter().all(|text| text.contains(AT)));
    seen.reserved_memory_bytes = Some(Counter::new(0));
    assert!(!said_of(&seen).contains("memory"), "{}", said_of(&seen));
    seen.reserved_memory_bytes = Some(Counter::new(3 * 1_048_576));
    assert!(said_of(&seen).contains("3.0 MB of memory reserved"), "{}", said_of(&seen));
    let mut held = |held| {
        seen.held = held;
        said_of(&seen)
    };
    let part = |megabytes: u64, total: Option<u64>| {
        let bytes = |megabytes| Counter::new(megabytes * 1_048_576);
        Some(DerivedHolding::Measured(HeldAmount::new(bytes(megabytes), total.map(bytes), HeldUnit::Bytes)))
    };
    let both = held(part(2, Some(8)));
    assert!(both.contains("It held 2.0 MB of 8.0 MB.") && both.contains("3.0 MB of memory reserved"), "{both}");
    assert!(held(part(2, None)).contains("It held 2.0 MB of what ran short."));
    let same = held(part(3, Some(8)));
    assert!(same.contains("It held 3.0 MB of 8.0 MB.") && !same.contains("reserved"), "one amount, said once: {same}");
    assert!(!held(Some(DerivedHolding::NotMeasured)).contains("held"));
    let sure = HeldAmount::new(Counter::new(2 * 1_048_576), None, HeldUnit::Bytes);
    let likely = held(Some(DerivedHolding::Concluded(sure)));
    assert!(likely.contains("It held 2.0 MB") && likely.contains("is likely, not certain."), "{likely}");
    assert!(!both.contains("likely"), "{both}");
    let workers = |amount, total: Option<u64>| {
        let part = HeldAmount::new(Counter::new(amount), total.map(Counter::new), HeldUnit::Workers);
        Some(DerivedHolding::Measured(part))
    };
    let some = held(workers(300, Some(1_512)));
    assert!(some.contains("It held 300 workers of the 1,512 that were checked."), "{some}");
    assert!(some.contains("3.0 MB of memory reserved"), "workers aren't that memory: {some}");
    let only = held(workers(1, Some(1)));
    assert!(only.contains("It held 1 worker of the 1 that was checked."), "{only}");
    assert!(held(workers(300, None)).contains("It held 300 workers of what ran short."));
    let mut wrote = |bytes| {
        seen.transaction.as_mut().unwrap().log_bytes = Some(Counter::new(bytes));
        said_of(&seen)
    };
    assert!(!wrote(0).contains("the log"));
    assert!(wrote(5 * 1_048_576).contains("Its transaction had written 5.0 MB to the log."));
    seen.database = Some("shop".into());
    seen.wait = Some(DerivedSightingWait {
        wait_type: Some("PAGE_LATCH".into()),
        resources: vec![page("2:1:128")],
        elapsed_ms: Some(Counter::new(4_200)),
    });
    let text = said_of(&seen);
    for shown in ["database shop", "PAGE_LATCH", "2:1:128", "4.2"] {
        assert!(text.contains(shown), "{shown} is missing in {text}");
    }
    seen.wait.as_mut().unwrap().elapsed_ms = None;
    assert!(said_of(&seen).contains("PAGE_LATCH") && !said_of(&seen).contains("4.2"));
    seen.wait.as_mut().unwrap().wait_type = None;
    assert!(said_of(&seen).contains("2:1:128") && !said_of(&seen).contains("PAGE_LATCH"));
}

#[test]
fn the_small_holders_are_one_line_with_or_without_the_whole() {
    let line = |holders, total: Option<u64>| {
        let bytes = |megabytes| Counter::new(megabytes * 1_048_576);
        let together = HeldAmount::new(bytes(2 * u64::from(holders)), total.map(bytes), HeldUnit::Bytes);
        let line = DerivedSmallHolders { observed_at: AT.into(), holders, most_each: bytes(2), together };
        said(&[small_holders(&line)])
    };
    let of_all = line(135, Some(1_000));
    assert!(of_all.contains(AT) && of_all.contains("135 other requests held 2.0 MB each at most, 27"), "{of_all}");
    assert!(line(135, None).contains("135 other requests held 2.0 MB each at most, 270"), "{}", line(135, None));
    assert!(line(1, Some(1_000)).contains("1 other request held 2.0 MB, "), "{}", line(1, Some(1_000)));
    let one_each = HeldAmount::new(Counter::new(40), Some(Counter::new(400)), HeldUnit::Workers);
    let small =
        DerivedSmallHolders { observed_at: AT.into(), holders: 40, most_each: Counter::new(1), together: one_each };
    let small = said(&[small_holders(&small)]);
    assert!(small.contains("40 other requests held 1 worker each at most, 10"), "{small}");
}

/// The count is one of the whole cluster, and the names are those of one node. Nobody may add them up.
#[test]
fn a_moment_says_how_many_waited_in_the_whole_cluster() {
    let mut seen = DerivedSighting::new(AT, Some(false), receipt());
    let mut said_of = |waiters: Option<(u32, Option<u64>)>| {
        seen.waiters = waiters.map(|(at_least, ms)| CountedWaiters { at_least, longest_ms: ms.map(Counter::new) });
        said(&sighting(&seen))
    };
    let (nothing, nobody) = (said_of(None), said_of(Some((0, None))));
    assert_eq!(nothing, nobody);
    let timed = said_of(Some((14, Some(40_000))));
    assert!(timed.contains("At least 14 requests in the whole cluster waited for it. The longest had waited 40"));
    assert!(timed.contains("each node records only waits in the parts that it leads"), "{timed}");
    let untimed = said_of(Some((1, None)));
    assert!(untimed.contains("At least 1 request in the whole cluster") && !untimed.contains("longest"), "{untimed}");
}

#[test]
fn a_wait_names_both_ends_and_says_if_the_server_does_not_know_one() {
    let mut case = DerivedParticipants::default();
    for (id, role) in [("61", Role::HeadBlocker), ("75", Role::Affected)] {
        let mut entry = seen(Some(DerivedActor::Activity(key(id))), [role]);
        entry.evidence.push(receipt_of(id));
        case.add(entry).unwrap();
    }
    let mut edge = DerivedWaitEdge {
        waiter: "75".into(),
        blocker: DerivedWaitBlocker::Participant { id: "61".into() },
        observed_at: AT.into(),
        wait_type: None,
        mode: None,
        held_mode: None,
        resource: None,
        object: None,
        object_kind: None,
        being_changed: None,
        index: None,
        elapsed_ms: Some(Counter::new(9_000)),
        basis: DerivedWaitBasis::EngineReported,
        evidence: vec![receipt_of("75")],
    };
    let text = |edge: &DerivedWaitEdge| said(&wait(edge, &case));
    assert!(text(&edge).starts_with("Session 75 had waited 9") && text(&edge).ends_with("for Session 61."));
    edge.elapsed_ms = None;
    assert_eq!(text(&edge), "Session 75 waited for Session 61.");
    let known = edge.clone();
    edge.blocker = DerivedWaitBlocker::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::UntrackedLatch };
    assert_eq!(text(&edge), "Session 75 waited, and the server doesn't know who had what it needed.");
    edge.elapsed_ms = Some(Counter::new(9_000));
    assert!(text(&edge).contains("had waited 9") && !text(&edge).contains("-5"));

    let with = |change: fn(&mut DerivedWaitEdge)| {
        let mut edge = known.clone();
        change(&mut edge);
        text(&edge)
    };
    let concluded = with(|edge| edge.basis = DerivedWaitBasis::Concluded);
    assert!(concluded.starts_with("Session 75 waited for Session 61. The server didn't name"), "{concluded}");
    assert!(concluded.ends_with("everybody there whose blocker it named waited for Session 61."), "{concluded}");
    let likely = with(|edge| edge.basis = DerivedWaitBasis::OnlyCandidate);
    assert!(likely.starts_with("Session 75 waited for Session 61. The server lists a lock of Session 61"), "{likely}");
    assert!(likely.ends_with("so this is likely and not certain."), "{likely}");
    assert_eq!(with(|edge| edge.basis = DerivedWaitBasis::LockPair), text(&known));
    let object = |edge: &mut DerivedWaitEdge| edge.object = Some("sales.orders".into());
    let details = all_differ(
        [
            with(object),
            with(|edge| {
                edge.object = Some("sales.orders".into());
                edge.index = Some("by_day".into());
            }),
            with(|edge| edge.wait_type = Some("ROW_LOCK".into())),
            with(|edge| edge.mode = Some("U".into())),
            with(|edge| edge.held_mode = Some("X".into())),
            with(|edge| (edge.mode, edge.held_mode) = (Some("U".into()), Some("X".into()))),
        ]
        .map(Message::from),
    );
    let kinds = [
        DerivedObjectKind::Table,
        DerivedObjectKind::View,
        DerivedObjectKind::Procedure,
        DerivedObjectKind::Function,
        DerivedObjectKind::Trigger,
        DerivedObjectKind::Other,
    ];
    let kinds = all_differ(kinds.map(|kind| {
        let mut edge = known.clone();
        (edge.object, edge.object_kind) = (Some("sales.orders".into()), Some(kind));
        text(&edge).into()
    }));
    assert!(kinds[2].ends_with("The wait was for procedure sales.orders."), "{}", kinds[2]);
    assert_eq!(kinds[5], details[0], "a kind without a name of its own");
    let changed = with(|edge| edge.being_changed = Some(true));
    assert!(changed.ends_with("It was being changed at that moment."), "{changed}");
    assert_eq!(with(|edge| edge.being_changed = Some(false)), with(|_| {}));
    assert!(details[1].contains("index by_day of sales.orders"), "{}", details[1]);
    assert!(details[5].contains("asked for U while X was held"), "{}", details[5]);
}

#[test]
fn many_waits_for_one_thing_are_counted_together() {
    let count = |wait_type: &str, waiters| DerivedWaitCount { wait_type: wait_type.into(), waiters };
    let mut wait = DerivedSharedWait {
        observed_at: AT.into(),
        waited_for: Contended::Resource(page("2:1:128")),
        object: None,
        object_kind: None,
        being_changed: None,
        object_seen_at: None,
        by_type: vec![count("SHARED", 30), count("EXCLUSIVE", 10)],
        longest_ms: None,
        evidence: vec![receipt()],
    };
    let text = shared_wait(&wait).render();
    assert!(text.contains("40 requests waited") && text.contains("2:1:128"), "{text}");
    wait.object = Some("sales.orders".into());
    assert!(shared_wait(&wait).render().contains("sales.orders"));
    wait.by_type = vec![count("SHARED", 1)];
    assert!(shared_wait(&wait).render().contains("1 request waited"));
    (wait.object_kind, wait.being_changed) = (Some(DerivedObjectKind::Procedure), Some(true));
    let text = shared_wait(&wait).render();
    assert!(
        text.contains("procedure sales.orders") && text.ends_with("It was being changed at that moment."),
        "{text}"
    );
}

#[test]
fn many_waits_that_the_server_only_counted_say_that_they_have_no_names() {
    let told = |waiters| {
        let wait = DerivedSharedWait {
            observed_at: AT.into(),
            waited_for: Contended::Unnamed(UnknownWaitOwner::LongQueue),
            object: None,
            object_kind: None,
            being_changed: None,
            object_seen_at: None,
            by_type: vec![DerivedWaitCount { wait_type: "ROW_LOCK".into(), waiters }],
            longest_ms: None,
            evidence: vec![receipt()],
        };
        shared_wait(&wait).render()
    };
    let counted = "waited for a lock. The server only counted them, so this reading has no names.";
    assert_eq!(told(480), format!("At {AT}, 480 sessions {counted}"));
    assert_eq!(told(1), format!("At {AT}, 1 session {counted}"));
}

#[test]
fn many_waits_for_one_client_say_who_it_is() {
    let told = |client, waiters| {
        let wait = DerivedSharedWait {
            observed_at: AT.into(),
            waited_for: Contended::Client(ClientWait { wait_type: "SENDS_ROWS".into(), client }),
            object: None,
            object_kind: None,
            being_changed: None,
            object_seen_at: None,
            by_type: vec![DerivedWaitCount { wait_type: "SENDS_ROWS".into(), waiters }],
            longest_ms: None,
            evidence: vec![receipt()],
        };
        shared_wait(&wait).render()
    };
    let shop = KnownClient::Program { login: "shop".into(), application: "shop-api".into() };
    let named = "with the application name shop-api and the login shop waited for the client to take the rows.";
    assert_eq!(told(shop.clone(), 480), format!("At {AT}, 480 requests {named}"));
    assert_eq!(told(shop, 1), format!("At {AT}, 1 request {named}"));
    assert_eq!(
        told(KnownClient::Statement { id: NativeIdentity::new("A") }, 3),
        format!("At {AT}, 3 requests with the same statement waited for the client to take the rows.")
    );
}

#[test]
fn a_text_from_an_earlier_look_says_when_it_was_read() {
    let entry = seen(None, [Role::Affected]);
    let mut shown = DerivedStatement::new(DefinitionPayload::from_redacted_text("SELECT 1".into()));
    let own = statement(&Statement::Suffered { statement: shown.clone() }, &entry);
    shown.text_from = Some(DerivedEarlierText { read_at: LATER.into(), capture: receipt().capture_ref() });
    let earlier = statement(&Statement::Suffered { statement: shown }, &entry);
    assert_eq!(earlier[..own.len()], own);
    let [read] = &earlier[own.len()..] else { panic!("{earlier:?}") };
    assert_eq!(read.render(), format!("Its text comes from an earlier look, at {LATER}."));
}

#[test]
fn a_statement_says_how_it_can_have_a_lock_that_its_text_does_not_show() {
    let entry = seen(None, [Role::Holder]);
    let mut shown = DerivedStatement::new(DefinitionPayload::from_redacted_text("DELETE FROM customers".into()));
    let own = statement(&Statement::Suffered { statement: shown.clone() }, &entry);
    let mut added = |inner: DerivedInnerLock| {
        shown.inner_lock = Some(inner);
        let said = statement(&Statement::Suffered { statement: shown.clone() }, &entry);
        assert_eq!(said[..own.len()], own);
        let [how] = &said[own.len()..] else { panic!("{said:?}") };
        how.render()
    };
    assert_eq!(
        added(DerivedInnerLock::Call),
        "It runs a function, a procedure or a block, and something in there took the lock. Which statement that was \
         isn't known."
    );
    assert_eq!(
        added(DerivedInnerLock::Unnamed { object: "shop.orders".into() }),
        "Its text doesn't name shop.orders. The statement can lock it through something that it runs or uses, such as a \
         function, a trigger, a foreign key or a view."
    );
}

#[test]
fn what_is_responsible_without_being_a_statement_is_named_with_its_proof() {
    let mut case = DerivedParticipants::default();
    let mut worker = seen(Some(DerivedActor::Activity(key("61"))), [Role::Holder]);
    worker.evidence.push(receipt());
    case.add(worker).unwrap();
    let part = |kind, proof| ResponsiblePart::new(kind, "nightly", proof, vec![receipt()]).unwrap();
    let kinds = [
        DerivedPartKind::Job,
        DerivedPartKind::Setting,
        DerivedPartKind::SchemaChange,
        DerivedPartKind::Maintenance,
        DerivedPartKind::ServiceLimit,
        DerivedPartKind::Application,
        DerivedPartKind::Login,
    ];
    let text = |part: &ResponsiblePart| said(&responsible_part(part, &case));
    let kinds = all_differ(kinds.map(|kind| Message::from(text(&part(kind, DerivedPartProof::EngineReported)))));
    assert!(kinds.iter().all(|text| text.contains("nightly")));
    let limit = part(DerivedPartKind::ServiceLimit, DerivedPartProof::ReachedLimit).at("100").unwrap();
    let limit = limit.reached("104").unwrap();
    assert!(text(&limit).contains("It was 100 at that time. 104 of it was in use."), "{}", text(&limit));
    assert!(text(&limit).ends_with("it had reached what it allows."), "{}", text(&limit));
    let listed = text(&part(DerivedPartKind::Application, DerivedPartProof::Listed { at: AT.into() }));
    assert!(
        listed.starts_with("The application nightly is responsible. A list of the server showed it at "),
        "{listed}"
    );
    let likely = |kind| text(&part(kind, DerivedPartProof::Likely));
    assert_eq!(likely(DerivedPartKind::Login), "The login nightly likely had a part in it.");
    assert_eq!(likely(DerivedPartKind::Application), "The application nightly likely had a part in it.");
    assert_eq!(likely(DerivedPartKind::Setting), "Setting nightly likely had a part in it.");
    assert_eq!(likely(DerivedPartKind::Job), "nightly likely had a part in it.");
    let job = DerivedPartProof::RanAsParticipant { participant: "61".into(), when: vec![DerivedWhen::look(AT)] };
    let job = part(DerivedPartKind::Job, job).on("sales.orders").unwrap();
    assert!(text(&job).ends_with("It concerned sales.orders. Session 61 worked for it."), "{}", text(&job));
}

#[test]
fn a_share_says_what_is_missing_in_its_counts() {
    let share = |change: fn(&mut RecordedShare)| {
        let mut share = RecordedShare {
            measure: WorkMeasure::LogicalReads,
            own: 600_000.0,
            own_extent: WorkExtent::Exact,
            of: ShareOf::RecordedStatements,
            whole: 800_000.0,
            whole_extent: WorkExtent::Exact,
            whole_unread: None,
            from: "2030-05-06T04:00:00Z".into(),
            until: "2030-05-06T06:00:00Z".into(),
            periods: 2,
            expected_periods: 2,
            calls: Some(300.0),
            also_in_callers: false,
            earlier: None,
        };
        change(&mut share);
        said(&impact(&DerivedImpact { score: 10.0, waiting: None, shares: vec![], over_day: vec![share] }))
    };
    let lost = message!("view.case.impact.lost").render();
    let nested = message!("view.case.impact.in_callers").render();
    let exact = share(|_| {});
    for shown in ["75% of all recorded page reads from memory", "600K of 800K", "300 times", "2.0K of that"] {
        assert!(exact.contains(shown), "{shown}: {exact}");
    }
    assert!(!exact.contains(&lost) && !exact.contains(&nested) && !exact.contains("Only"), "{exact}");
    assert!(!exact.contains("usable number"), "{exact}");
    assert!(share(|share| share.own_extent = WorkExtent::AtLeast).contains(&lost));
    assert!(share(|share| share.whole_extent = WorkExtent::AtLeast).contains(&lost));
    assert!(share(|share| share.also_in_callers = true).contains(&nested));
    assert!(share(|share| share.periods = 1).contains("Only 1 of the 2 intervals"));
    assert!(!share(|share| share.calls = None).contains("times"));
    let (one, three) = (share(|share| share.whole_unread = Some(1)), share(|share| share.whole_unread = Some(3)));
    assert!(one.contains("One row has no usable number for this."), "{one}");
    assert!(three.contains("3 rows have no usable number for this."), "{three}");
    assert!(three.contains("the share can be smaller"), "{three}");
}

/// The object is what the others waited for, so whoever waited for it was there too. That says nothing about its part.
#[test]
fn only_a_contributor_can_have_been_no_more_than_near() {
    let told = |role, held| {
        let mut entry = seen(None, [role]);
        entry.sightings.push(DerivedSighting::new(AT, None, receipt()));
        said(&part_in_case(&entry.holding(held)))
    };
    let there = || DerivedHolding::OnAffectedObject;
    let near = message!("view.case.role.at_affected_object").render();
    assert_eq!(told(Role::Contributor, there()), near);
    assert_eq!(told(Role::Contributor, DerivedHolding::NotMeasured), role_message(Role::Contributor).render());
    assert_eq!(told(Role::Affected, there()), role_message(Role::Affected).render());
}
