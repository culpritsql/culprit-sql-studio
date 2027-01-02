use super::*;
use crate::activity::CodeContent;
use culprit_model::{NativeActivityIdentity, wait_resources::WaitResourceKind};

/// The longest that a server's own column has: 128 characters of three bytes each.
const LONG_NAME: usize = 3 * 128;
/// 4,096 characters of a statement, which is all that a question asks for.
const LONG_TEXT: usize = 4_096;

fn key(id: u32) -> ActivityKey {
    let identity = |id: String| NativeActivityIdentity { id, generation: "2026-11-13T11:00:00.1234567".into() };
    ActivityKey { session: identity(id.to_string()), request: Some(identity("0".into())), transaction: None }
}

fn lock(name: &str) -> ObservedWaitResource {
    let native = NativeIdentity::new(name).qualified("source", "the column of the request that names it");
    ObservedWaitResource { kind: WaitResourceKind::DataLock, native }
}

/// A session with everything that a poll can record of it, and each part as long as it gets.
fn member(id: u32) -> ChainMember {
    let statement = NativeIdentity::new("0A".repeat(44))
        .qualified("database_id", "32767")
        .qualified("native_object", "the column that names the statement")
        .qualified("statement_start_offset", id.to_string())
        .qualified("statement_end_offset", "2147483647");
    ChainMember {
        key: key(id),
        statement: Some(statement),
        code: None,
        query_hash: Some("A".repeat(18)),
        last_request: None,
        transaction: Some(i64::MAX.to_string()),
        wait: Some(AskedWait {
            for_lock: Some(true),
            native_type: Some("W".repeat(60)),
            resources: vec![lock(&"r".repeat(256))],
            owners: vec![ActivityWaitOwner::Session { id: (id + 1).to_string(), generation: None }],
        }),
    }
}

fn sql(length: usize) -> DefinitionPayload {
    DefinitionPayload::from_redacted_text("s".repeat(length))
}

fn answer(id: u32, statement: DefinitionPayload) -> ChainAnswer {
    let asked = member(id);
    let waited_for = LockedObject {
        resource: lock(&"r".repeat(256)),
        name: "n".repeat(2 * LONG_NAME + 1),
        index: Some("i".repeat(LONG_NAME)),
        kind: Some(DerivedObjectKind::Procedure),
        seen_at: "2026-11-13T11:00:02.123456700Z".into(),
    };
    ChainAnswer { statement, waited_for: Some(waited_for), ..ChainAnswer::about(&asked) }
}

fn ids(chain: &AskedChain) -> Vec<&str> {
    chain.members.iter().map(|member| member.key.session.id.as_str()).collect()
}

#[test]
fn a_question_has_room_for_eleven_others_with_the_longest_names() {
    let chain = AskedChain::of((1..=20).map(member));
    assert_eq!((chain.members.len(), chain.left_out), (MAX_CHAIN_MEMBERS - 1, 9));
    assert_eq!(ids(&chain)[..3], ["1", "2", "3"], "the first ones matter most");
    assert!(room::Room::for_chain().takes_all(&chain.members));
}

/// Nothing says how long the name of a lock may get. The first ones stay, and the others are counted.
#[test]
fn a_chain_without_room_loses_its_end_and_says_how_much() {
    let huge = |id| {
        let mut member = member(id);
        member.wait.as_mut().unwrap().resources = vec![lock(&"r".repeat(4_000))];
        member
    };
    let chain = AskedChain::of([huge(1), huge(2), huge(3), huge(4), huge(5), huge(6), member(7)]);
    let kept = chain.members.len();
    assert!((3..6).contains(&kept), "{kept}");
    assert_eq!(chain.left_out as usize, 7 - kept, "a smaller one never takes the place of one that matters more");
    assert_eq!(ids(&chain), (1..=kept).map(|id| id.to_string()).collect::<Vec<_>>());
    assert!(!chain.is_empty() && AskedChain::none().is_empty());
}

#[test]
fn the_names_of_all_locks_stay_and_the_first_texts_get_the_room_that_is_left() {
    let asked: Vec<_> = (1..=12).map(key).collect();
    // The server answers in an order of its own.
    let answers = (1..=12).rev().map(|id| answer(id, sql(LONG_TEXT))).collect();
    let shared = room::share(answers, &asked.iter().collect::<Vec<_>>());
    assert!(are_valid(&shared));
    assert_eq!(shared.iter().map(|answer| &answer.key).collect::<Vec<_>>(), asked.iter().collect::<Vec<_>>());
    assert!(shared.iter().all(|answer| answer.waited_for.is_some() && answer.ran.is_some()));
    let with_text = shared.iter().take_while(|answer| answer.statement.is_available()).count();
    assert!(with_text >= 2, "the request itself and the one in front of it: {with_text}");
    let oversized = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
    assert!(shared[with_text..].iter().all(|answer| answer.statement == oversized));
    // A short one still fits behind a long one that didn't.
    let answers = (1..=12).map(|id| answer(id, sql(if id < 12 { LONG_TEXT } else { 10 }))).collect();
    let shared = room::share(answers, &asked.iter().collect::<Vec<_>>());
    assert!(shared[11].statement.is_available());
}

/// A whole batch is a text too.
#[test]
fn the_text_of_a_batch_has_the_same_limit() {
    let batch = |id, length| {
        let identity = CodeIdentity::new(NativeIdentity::new("0B".repeat(20)));
        let content = CodeContent::Batch { text: sql(length) };
        let code = RequestCode { identity, content, phase: culprit_model::request_code::CodePhase::Unknown };
        let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        ChainAnswer { code: Some(code), ..answer(id, missing) }
    };
    let mut known = batch(1, 10);
    assert!(known.saved_text_key().is_none(), "the request names a statement inside this batch");
    let mut asked_batch = member(1);
    asked_batch.statement = None;
    asked_batch.code = Some(known.code.as_ref().unwrap().identity.clone());
    known.ran = asked_batch.work_name();
    assert!(known.saved_text_key().is_some(), "the request names the entire batch");
    let asked = [key(1), key(2)];
    let shared = room::share(vec![batch(1, 2 * MAX_ANSWER_BYTES), batch(2, 10)], &asked.iter().collect::<Vec<_>>());
    let text = |answer: &ChainAnswer| answer.code.as_ref().and_then(RequestCode::batch).cloned().unwrap();
    assert_eq!(text(&shared[0]), DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized });
    assert_eq!(text(&shared[1]), sql(10));
    let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    assert!(shared.iter().all(|answer| answer.statement == missing), "that one was missing for another reason");
}

#[test]
fn an_answer_belongs_to_what_the_poll_had_named() {
    let asked = member(1);
    let good = answer(1, sql(10));
    assert!(good.is_about(&asked));
    let other = |change: fn(&mut ChainMember)| {
        let mut asked = asked.clone();
        change(&mut asked);
        !good.is_about(&asked)
    };
    assert!(other(|asked| asked.key = key(2)), "another session");
    assert!(other(|asked| asked.statement = Some(NativeIdentity::new("another"))), "another statement");
    assert!(other(|asked| asked.query_hash = None), "the statement can have changed");
    assert!(other(|asked| asked.wait.as_mut().unwrap().resources = vec![lock("another")]), "another lock");
    assert!(other(|asked| asked.wait.as_mut().unwrap().for_lock = None), "nobody said that it is a lock");
}

#[test]
fn the_next_read_skips_only_proven_texts_and_keeps_every_lock_owner() {
    let own = member(1);
    let known = [1, 2, 4].map(|n| answer(n, sql(32)).saved_text_key().unwrap());
    let mut chain = AskedChain::of([member(2), member(3)]);
    let participants = chain.members.clone();
    chain.skip_saved_texts(&own, &known.clone().into());
    assert_eq!(chain.members, participants);
    assert!(chain.already_has_text(&own));
    assert!(chain.already_has_text(&member(2)));
    assert!(!chain.already_has_text(&member(3)));
    assert!(!chain.already_has_text(&member(4)), "the other question's participant");
    assert!(chain.names_only_asked_texts(&own));
    chain.saved_texts.insert(known[2].clone());
    assert!(!chain.names_only_asked_texts(&own));
    chain.skip_saved_texts(&own, &BTreeSet::new());
    assert!(chain.saved_texts.is_empty());
    assert!(ChainAnswer::about(&own).saved_text_key().is_none());
}

#[test]
fn a_reused_session_or_different_statement_can_still_need_a_text() {
    let own = member(1);
    let mut chain = AskedChain::none();
    chain.skip_saved_texts(&own, &BTreeSet::from([answer(1, sql(40)).saved_text_key().unwrap()]));
    assert!(chain.already_has_text(&own));
    let mut other_request = own.clone();
    other_request.key.request.as_mut().unwrap().generation.push('1');
    let mut other_transaction = own.clone();
    other_transaction.key.transaction = Some("new".into());
    let other_offset = ChainMember { statement: member(2).statement, ..own.clone() };
    let other_hash = ChainMember { query_hash: Some("B".repeat(18)), ..own.clone() };
    let unnamed = ChainMember { statement: None, ..own.clone() };
    for changed in [other_request, other_transaction, other_offset, other_hash, unnamed] {
        assert!(!chain.already_has_text(&changed));
    }
}

/// The case shows its question beside the answer, and the collector sends the parts of it to the server.
#[test]
fn a_question_names_nobody_with_a_part_that_no_server_sends() {
    let valid = |change: fn(&mut ChainMember)| {
        let ended = EndedRequest { began: "2026-11-13T10:59:00".into(), ended: "2026-11-13T10:59:01".into() };
        let code = Some(CodeIdentity::new(NativeIdentity::new("0B")));
        let mut one = ChainMember { code, last_request: Some(ended), ..member(1) };
        change(&mut one);
        one.is_valid()
    };
    assert!(valid(|_| {}));
    assert!(!valid(|one| one.key.session.id.clear()), "a session without an ID");
    assert!(!valid(|one| one.statement = Some(NativeIdentity::new(""))));
    assert!(!valid(|one| one.code = Some(CodeIdentity::new(NativeIdentity::new("")))));
    assert!(!valid(|one| one.query_hash = Some("A".repeat(200))));
    assert!(!valid(|one| one.last_request.as_mut().unwrap().began.clear()));
    assert!(!valid(|one| one.last_request.as_mut().unwrap().ended.clear()));
    assert!(!valid(|one| one.transaction = Some(" ".into())));
    assert!(!valid(|one| one.wait.as_mut().unwrap().native_type = Some("W".repeat(MAX_NAME_BYTES + 1))));
    assert!(!valid(|one| one.wait.as_mut().unwrap().resources.push(lock(""))));
}

/// An answer comes from a server, or from a file that somebody could have changed.
#[test]
fn an_answer_with_a_part_that_can_not_be_true_is_refused() {
    let valid = |change: fn(&mut ChainAnswer)| {
        let held = HeldLock {
            seen_at: "2026-11-13T11:00:02.123456700Z".into(),
            transaction: "7".into(),
            resource: lock("r"),
            mode: Some(HeldLockMode { native: "Sch-M".into(), changes_object: true }),
        };
        let code = RequestCode {
            identity: CodeIdentity::new(NativeIdentity::new("0B")),
            content: CodeContent::Unknown,
            phase: culprit_model::request_code::CodePhase::Unknown,
        };
        let taker = LockTaker::ProbablyStatement;
        let mut one = ChainAnswer { lock: Some(taker), held: Some(held), code: Some(code), ..answer(1, sql(10)) };
        change(&mut one);
        one.is_valid()
    };
    assert!(valid(|_| {}));
    assert!(!valid(|one| one.key.session.id.clear()));
    assert!(!valid(|one| one.query_hash = Some(String::new())));
    assert!(!valid(|one| one.code.as_mut().unwrap().identity = CodeIdentity::new(NativeIdentity::new(""))));
    assert!(!valid(|one| one.held = None), "nobody saw the lock that the statement is said to have taken");
    assert!(valid(|one| (one.held, one.lock) = (None, None)));
    // What took the lock has to be what ran.
    assert!(!valid(|one| one.lock = Some(LockTaker::LastRequestChangesObject)), "a statement ran");
    let after_its_last_request = |one: &mut ChainAnswer| {
        one.ran.as_mut().unwrap().kind = WorkKind::LastRequest;
        one.lock = Some(LockTaker::LastRequestChangesObject);
    };
    assert!(valid(after_its_last_request));
    assert!(!valid(|one| {
        one.ran.as_mut().unwrap().kind = WorkKind::LastRequest;
        one.lock = Some(LockTaker::LastRequestChangesObject);
        one.held.as_mut().unwrap().mode.as_mut().unwrap().changes_object = false;
    }));
    // The lock that it had, and the object that it waited for.
    assert!(!valid(|one| one.held.as_mut().unwrap().seen_at = "yesterday".into()));
    assert!(!valid(|one| one.held.as_mut().unwrap().transaction.clear()));
    assert!(!valid(|one| one.held.as_mut().unwrap().resource = lock("")));
    assert!(!valid(|one| one.held.as_mut().unwrap().mode.as_mut().unwrap().native.clear()));
    assert!(!valid(|one| one.waited_for.as_mut().unwrap().resource = lock("")));
    assert!(!valid(|one| one.waited_for.as_mut().unwrap().name = " ".into()));
    assert!(!valid(|one| one.waited_for.as_mut().unwrap().name = "n".repeat(MAX_NAME_BYTES + 1)));
    assert!(!valid(|one| one.waited_for.as_mut().unwrap().index = Some(String::new())));
    assert!(!valid(|one| one.waited_for.as_mut().unwrap().seen_at.clear()));
    // A way to find the name is only there without the name.
    fn lookup() -> Option<NameLookup> {
        Some(NameLookup { command: "SELECT 1".into(), permission: "VIEW DEFINITION".into() })
    }
    assert!(valid(|one| (one.waited_for, one.object_lookup) = (None, lookup())));
    assert!(!valid(|one| one.object_lookup = lookup()));
    assert!(!valid(|one| {
        (one.waited_for, one.object_lookup) = (None, lookup());
        one.object_lookup.as_mut().unwrap().command.clear();
    }));
}

/// Each of these alone is worth a line in the case, because the poll didn't have it.
#[test]
fn an_answer_is_known_as_soon_as_one_of_its_parts_says_something() {
    let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    let nothing = || ChainAnswer { waited_for: None, ..answer(1, missing.clone()) };
    let code = |content| {
        let identity = CodeIdentity::new(NativeIdentity::new("0B"));
        Some(RequestCode { identity, content, phase: culprit_model::request_code::CodePhase::Unknown })
    };
    let held =
        HeldLock { seen_at: "2026-11-13T11:00:02Z".into(), transaction: "7".into(), resource: lock("r"), mode: None };
    let unknown = LockTaker::Unknown { reason: DerivedUnproven::Ended };
    assert!(!nothing().is_known() && !nothing().has_text());
    assert!(!ChainAnswer { lock: Some(unknown), code: code(CodeContent::Unknown), ..nothing() }.is_known());
    for said in [
        answer(1, sql(10)),
        ChainAnswer { lock: Some(LockTaker::ProbablyStatement), ..nothing() },
        ChainAnswer { held: Some(held), ..nothing() },
        ChainAnswer { waited_for: answer(1, sql(10)).waited_for, ..nothing() },
        ChainAnswer { code: code(CodeContent::Batch { text: sql(10) }), ..nothing() },
    ] {
        assert!(said.is_known(), "{said:?}");
    }
    assert!(answer(1, sql(10)).has_text());
    assert!(ChainAnswer { code: code(CodeContent::Batch { text: sql(10) }), ..nothing() }.has_text());
}

/// The server answers later than the poll. Another transaction of the session can have the lock by then.
#[test]
fn a_lock_or_a_lookup_counts_only_for_the_request_that_the_poll_saw() {
    let held = |transaction: &str| HeldLock {
        seen_at: "2026-11-13T11:00:02Z".into(),
        transaction: transaction.into(),
        resource: lock("r"),
        mode: None,
    };
    let asked = member(1);
    let own = asked.transaction.clone().unwrap();
    assert!(ChainAnswer { held: Some(held(&own)), ..answer(1, sql(10)) }.is_about(&asked));
    assert!(!ChainAnswer { held: Some(held("7")), ..answer(1, sql(10)) }.is_about(&asked));
    let lookup = Some(NameLookup { command: "SELECT 1".into(), permission: "VIEW DEFINITION".into() });
    let unnamed = ChainAnswer { waited_for: None, object_lookup: lookup, ..answer(1, sql(10)) };
    assert!(unnamed.is_about(&asked));
    assert!(!unnamed.is_about(&ChainMember { wait: None, ..asked.clone() }), "it waited for no lock");
    let mut idle = asked;
    idle.key.request = None;
    assert!(!ChainAnswer { key: idle.key.clone(), ..unnamed }.is_about(&idle), "it ran nothing");
}

/// Each session costs a part of the read. One that is named twice would take the place of another.
#[test]
fn a_question_names_each_session_once_and_only_as_many_as_fit() {
    let about = crate::activity::focused_requests::request("orders", Some("query"), None, None);
    let chain = |members| AskedChain { members, ..AskedChain::none() };
    assert!(about.accepts_chain(&AskedChain::of([member(1), member(2)])));
    assert!(!about.accepts_chain(&chain(vec![member(1), member(1)])), "the same one twice");
    let own = ChainMember { key: about.original.key.clone(), ..member(1) };
    assert!(!about.accepts_chain(&chain(vec![own])), "the request itself");
    assert!(!about.accepts_chain(&chain(vec![ChainMember { transaction: Some(String::new()), ..member(1) }])));
    assert!(about.accepts_chain(&chain((1..MAX_CHAIN_MEMBERS as u32).map(member).collect())));
    assert!(!about.accepts_chain(&chain((1..=MAX_CHAIN_MEMBERS as u32).map(member).collect())));
    // A text that the collector has already, and nobody asks about.
    let known = |id| answer(id, sql(10)).saved_text_key().unwrap();
    let mut saved = chain(vec![member(1)]);
    saved.saved_texts.insert(known(1));
    assert!(about.accepts_chain(&saved));
    saved.saved_texts = BTreeSet::from([known(2)]);
    assert!(!about.accepts_chain(&saved));
    // So many owners that not even the name of a text fits behind them.
    let mut full = chain(vec![member(1)]);
    while about.accepts_chain(&full) {
        let owner = ActivityWaitOwner::Session { id: "2".into(), generation: None };
        full.members[0].wait.as_mut().unwrap().owners.push(owner);
    }
    full.members[0].wait.as_mut().unwrap().owners.pop();
    assert!(about.accepts_chain(&full));
    full.saved_texts.insert(known(1));
    assert!(!about.accepts_chain(&full));
}

/// Otherwise a case would name somebody who had nothing to do with the wait.
#[test]
fn an_answer_says_something_about_those_in_the_question_and_once_about_each() {
    let about = crate::activity::focused_requests::request("orders", Some("query"), None, None);
    let chain = AskedChain { left_out: 3, ..AskedChain::of([member(1), member(2)]) };
    let fits = |answers| about.is_answered_by(&chain, &ChainAnswers { left_out: 3, answers, missing: vec![] });
    let own = ChainAnswer::about(&ChainMember::of(&about.original));
    assert!(fits(vec![own, answer(1, sql(10)), answer(2, sql(10))]));
    assert!(fits(vec![]), "nobody was there any more");
    assert!(!fits(vec![answer(3, sql(10))]), "nobody asked about that one");
    assert!(!fits(vec![answer(1, sql(10)), answer(1, sql(10))]));
    assert!(!fits(vec![answer(1, sql(MAX_ANSWER_BYTES))]), "a longer text than the file has room for");
    assert!(!fits(vec![ChainAnswer { query_hash: Some(String::new()), ..answer(1, sql(10)) }]));
    let none = ChainAnswers { left_out: 2, answers: vec![], missing: vec![] };
    assert!(!about.is_answered_by(&chain, &none), "it counts others who were left out than the question");
    let saved: AskedChain = serde_json::from_str(&serde_json::to_string(&chain).unwrap()).unwrap();
    assert_eq!(saved, chain, "a case still says how many it left out");
}
