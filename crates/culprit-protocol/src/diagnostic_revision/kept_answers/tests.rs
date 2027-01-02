use super::*;
use AnsweredPart::{ObjectName, Text};
use culprit_model::{CaptureIdentity, identity::CaptureRevision};

fn capture(id: &str) -> DiagnosticCaptureRef {
    DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: id.into(),
            revision: Some(CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: "1".into() }),
        },
        manifest_sha256: "1".repeat(64).into(),
        source_scope_id: "2".repeat(64),
    }
}

fn session(id: &str) -> NativeActivityIdentity {
    NativeActivityIdentity { id: id.into(), generation: "2026-11-13T10:00:00Z".into() }
}

/// An answer with these texts. A session whose name begins with `blocker` was in the way.
pub(in crate::diagnostic_revision) fn texts(id: &str, sessions: &[&str]) -> NewAnswer {
    let blockers = sessions.iter().filter(|name| name.starts_with("blocker"));
    let in_the_way = blockers.map(|name| session(name)).collect();
    let mut answer = NewAnswer { capture: capture(id), says: Vec::new(), in_the_way };
    sessions.iter().for_each(|name| answer.say(&session(name), BTreeSet::from([Text]), None));
    answer
}

fn ids(kept: &[KeptAnswer]) -> Vec<&str> {
    kept.iter().map(|one| one.capture.capture.observation_id.as_str()).collect()
}

fn kept(answers: Vec<NewAnswer>) -> Vec<KeptAnswer> {
    let mut kept = Vec::new();
    for answer in answers {
        let before = kept.clone();
        keep(&mut kept, answer);
        assert!(are_valid(&kept));
        assert!(follow(&before, &kept), "{:?} can't become {:?}", ids(&before), ids(&kept));
    }
    kept
}

#[test]
fn an_answer_stays_only_for_what_no_earlier_one_said() {
    let again = kept(vec![texts("first", &["blocker", "waiter"]), texts("again", &["blocker"])]);
    assert_eq!(ids(&again), ["first"], "the same session has another text by now, and that belongs to a later time");

    let mut names = texts("names", &["waiter"]);
    names.say(&session("waiter"), BTreeSet::from([ObjectName]), None);
    let both = kept(vec![texts("first", &["blocker", "waiter"]), names, texts("nothing", &[])]);
    assert_eq!(ids(&both), ["first", "names"]);
    let new = AnsweredSession { text_key: None, session: session("waiter"), parts: BTreeSet::from([ObjectName]) };
    assert_eq!(both[1].adds, [new], "the text was known");
}

#[test]
fn the_text_of_a_blocker_stays_when_a_case_has_too_many_answers() {
    let four = || ["blocker 1", "waiter 1", "waiter 2", "waiter 3"].map(|name| texts(name, &[name]));
    let with = |fifth: &str| ids(&kept(four().into_iter().chain([texts(fifth, &[fifth])]).collect())).join(", ");
    assert_eq!(with("waiter 4"), "blocker 1, waiter 1, waiter 2, waiter 3");
    assert_eq!(with("blocker 2"), "blocker 1, waiter 1, waiter 2, blocker 2");

    let blockers = (1..=5).map(|at| format!("blocker {at}")).collect::<Vec<_>>();
    let all = kept(blockers.iter().map(|name| texts(name, &[name])).collect());
    assert_eq!(ids(&all), ["blocker 1", "blocker 2", "blocker 3", "blocker 4"]);
}

#[test]
fn a_later_revision_never_loses_an_answer() {
    let four = kept(["blocker", "waiter 1", "waiter 2", "waiter 3"].map(|name| texts(name, &[name])).into());
    assert!(follow(&[], &four));
    for at in 0..four.len() {
        let mut fewer = four.clone();
        fewer.remove(at);
        assert!(!follow(&four, &fewer), "{at}");
    }
    let mut new = four[0].clone();
    new.capture = capture("new");
    let instead_of = |at: usize, new: KeptAnswer| {
        let mut changed = four.clone();
        changed.remove(at);
        changed.push(new);
        follow(&four, &changed)
    };
    assert!(instead_of(3, new.clone()));
    assert!(!instead_of(0, new.clone()), "it has the text of the blocker");
    assert!(!instead_of(3, KeptAnswer { has_text_of_a_blocker: false, ..new.clone() }));
    let two = &four[..2];
    assert!(!follow(two, &[four[0].clone(), new]), "there was still room for it");
    let (first, second) = (four[0].clone(), four[1].clone());
    assert!(!follow(two, &[second, first]), "the order is that of the reads");
}

/// The store of the collector keeps each of these captures as long as the case, so none may be made up.
#[test]
fn a_kept_answer_names_its_read_once_and_what_it_said_of_whom() {
    let valid = |change: fn(&mut Vec<KeptAnswer>)| {
        let mut both = kept(vec![texts("first", &["blocker"]), texts("second", &["waiter"])]);
        both[1].adds[0].text_key = Some("3".repeat(64).into());
        change(&mut both);
        are_valid(&both)
    };
    assert!(valid(|_| {}));
    assert!(!valid(|kept| kept[1].capture.source_scope_id.clear()));
    assert!(!valid(|kept| kept[1].capture = kept[0].capture.clone()), "one read, kept twice");
    assert!(!valid(|kept| kept[1].adds.clear()), "a read that said nothing");
    assert!(!valid(|kept| kept[1].adds = vec![kept[1].adds[0].clone(); MAX_CHAIN_MEMBERS + 1]));
    assert!(!valid(|kept| kept[1].adds[0].session.id.clear()));
    assert!(!valid(|kept| kept[1].adds[0].parts.clear()));
    assert!(!valid(|kept| kept[1].adds[0].parts = BTreeSet::from([ObjectName])), "the key of a text that isn't there");
    assert!(!valid(|kept| kept[1].adds[0].text_key = Some("3".into())));
    let one = || kept(vec![texts("first", &["blocker"])]).remove(0);
    let many = |count: usize| {
        let named = |at: usize| KeptAnswer { capture: capture(&format!("read {at}")), ..one() };
        (0..count).map(named).collect::<Vec<_>>()
    };
    assert!(are_valid(&many(MAX_KEPT_ANSWERS)) && !are_valid(&many(MAX_KEPT_ANSWERS + 1)));
}

/// A case has room for a few answers. Those about the sessions that the others wait for stay, so nobody may be missed.
#[test]
fn an_answer_says_what_is_known_of_each_session_and_which_of_them_are_in_the_way() {
    use crate::activity::{
        ActivityWait, ActivityWaitOwner, CodeIdentity, CodePhase, HeldLock, LockTaker, LockedObject,
        focused_requests::{Point, named_request},
    };
    use AnsweredPart::{HeldLock as Held, LockTaker as Taker, ModuleName};
    use culprit_model::{
        ActivityKey, NativeIdentity,
        plan::PayloadUnavailable,
        wait_resources::{ObservedWaitResource, WaitResourceKind},
    };
    let sql = || DefinitionPayload::from_redacted_text("SELECT 1".into());
    let missing = || DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "first".into() };
    let mut asked = named_request(true);
    let waits = |id: &str, owner: Option<&str>| {
        let wait = owner.map(|owner| ActivityWait {
            class: None,
            identified_resources: vec![],
            native_type: None,
            elapsed_ms: None,
            owners: vec![ActivityWaitOwner::Session { id: owner.into(), generation: Some("first".into()) }],
            resources: None,
        });
        let key = ActivityKey { session: named(id), request: None, transaction: None };
        Point { key, wait, ..asked.original.clone() }
    };
    let rows = [waits("75", Some("61")), waits("61", Some("50")), waits("50", Some("40")), waits("40", None)];
    asked.original = rows[0].clone();

    let lock = ObservedWaitResource { kind: WaitResourceKind::DataLock, native: NativeIdentity::new("orders") };
    let held = || HeldLock { seen_at: "11:00".into(), transaction: "9".into(), resource: lock.clone(), mode: None };
    let object = || LockedObject {
        resource: lock.clone(),
        name: "orders".into(),
        index: None,
        kind: None,
        seen_at: "11:00".into(),
    };
    let code = |content| RequestCode {
        identity: CodeIdentity::new(NativeIdentity::new("code")),
        content,
        phase: CodePhase::Unknown,
    };
    let module = |name: Option<&str>| CodeContent::module(NativeIdentity::new("7"), name.map(str::to_owned), None);
    let answer = |id: &str, change: &dyn Fn(&mut ChainAnswer)| {
        let key = ActivityKey { session: named(id), request: None, transaction: None };
        let mut answer = ChainAnswer {
            key,
            ran: None,
            query_hash: None,
            statement: missing(),
            code: None,
            lock: None,
            held: None,
            waited_for: None,
            object_lookup: None,
        };
        change(&mut answer);
        answer
    };
    let answers = vec![
        answer("81", &|one| one.lock = Some(LockTaker::ProbablyStatement)),
        answer("82", &|one| one.held = Some(held())),
        answer("83", &|one| one.waited_for = Some(object())),
        answer("84", &|one| one.statement = sql()),
        answer("85", &|one| one.code = Some(code(CodeContent::Batch { text: sql() }))),
        answer("86", &|one| one.code = Some(code(module(Some("close_day"))))),
        answer("87", &|one| one.code = Some(code(module(None)))),
    ];
    let said = crate::activity::ChainAnswers { left_out: 0, answers, missing: vec![] };
    let (rows, capture) = (rows.iter().collect(), capture("read"));
    let read = ChainRead { said: &said, focus: &asked, saw_the_chain: true, rows, read_at: "11:00", capture: &capture };
    let new = NewAnswer::of(&read);
    let says = new.says.iter().map(|one| (one.session.id.as_str(), one.parts.iter().copied().collect::<Vec<_>>()));
    assert_eq!(
        says.collect::<Vec<_>>(),
        [
            ("81", vec![Taker]),
            ("82", vec![Held]),
            ("83", vec![ObjectName]),
            ("84", vec![Text]),
            ("85", vec![Text]),
            ("86", vec![ModuleName]),
        ],
        "nobody knows the name of the last one"
    );
    // 75 waits for 61 itself, and the chain ends with 40. 50 only stands in between.
    let in_the_way = new.in_the_way.iter().map(|session| session.id.as_str()).collect::<Vec<_>>();
    assert_eq!(in_the_way, ["40", "61", "81", "82"]);
}
