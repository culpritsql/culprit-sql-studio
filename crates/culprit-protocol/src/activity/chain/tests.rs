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
