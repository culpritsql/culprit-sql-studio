use super::*;
use crate::{
    blocking::made_up_engine::{
        ANYBODY, ENGINE, Point, QUEUE, after_request, began_with_request, behind_unseen, capture, chain_read, focus_on,
        idle_session, in_transaction, index, receipt, request, session_owner, text_of, waited_for, waits_for_memory,
        waits_on, with_log, with_memory, with_memory_in, with_memory_of, working_for,
    },
    case::Case as WholeCase,
};
use culprit_model::{
    NativeIdentity,
    coverage::{UnlistedQueryMemory, UnlistedReservations},
    derived_diagnosis::{
        DerivedAttributionStatus as Status, DerivedLockBasis, DerivedObjectKind, DerivedTransactionStart,
    },
    plan::{ActivityClient, PayloadUnavailable},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    TransactionWaitOwner, UnknownWaitOwner,
    activity::{
        ActivityBlockingFocusResult, ActivityWaitClass, ChainAnswer, CodeContent, CodeIdentity, CodePhase, HeldLock,
        HeldLockMode, LockedObject, MAX_CHAIN_MEMBERS, MemoryQueue,
    },
    derived_diagnosis::participants::{
        DerivedEndCount, DerivedHolding, DerivedInnerLock, DerivedParticipantStatement, DerivedUnproven, HeldAmount,
        HeldUnit,
    },
};

const AT: &str = "2026-11-13T11:00:00.1Z";

fn seen<T>(rows: &[Point], complete: bool, look: impl FnOnce(SeenAt<'_, '_, Point>) -> T) -> T {
    let index = index(rows);
    let receipts: Vec<_> = rows.iter().map(receipt).collect();
    let receipts = rows.iter().zip(&receipts).map(|(row, receipt)| (row.key.clone(), receipt)).collect();
    look(SeenAt::new(&index, &receipts, AT, complete))
}

fn read(rows: &[Point], complete: bool, key: &ActivityKey, same: Option<&Contended>) -> DerivedParticipants {
    let taken = seen(rows, complete, |seen| taking_part(&seen, key, same, &ENGINE).unwrap());
    assert!(taken.is_valid());
    taken
}

fn behind(id: &str, owner: ActivityWaitOwner, waited_ms: u64) -> Point {
    let mut row = request(id);
    waits_on(&mut row, vec![owner]);
    row.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(waited_ms));
    row
}

fn session(id: &str) -> ActivityWaitOwner {
    session_owner(&request::<std::convert::Infallible>(id))
}

/// The server names the session by its number only.
fn invisible(id: &str) -> ActivityWaitOwner {
    ActivityWaitOwner::Session { id: id.into(), generation: None }
}

fn page(id: &str) -> ObservedWaitResource {
    ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new(id) }
}

fn same_page(id: &str) -> Contended {
    Contended::Resource(page(id))
}

fn on_page(mut row: Point, id: &str, latch: &str) -> Point {
    row.waiting_on_lock = Some(false);
    let wait = row.wait.as_mut().unwrap();
    (wait.identified_resources, wait.native_type) = (vec![page(id)], Some(latch.into()));
    row
}

fn roles(taken: &DerivedParticipants, role: Role) -> Vec<&str> {
    taken.entries.iter().filter(|one| one.is(role)).map(DerivedParticipant::id).collect()
}

fn edges(taken: &DerivedParticipants) -> Vec<(&str, Option<&str>)> {
    taken.edges.iter().map(|edge| (edge.waiter.as_str(), edge.blocker_id())).collect()
}

/// Three updates wait in a row, and the session at the end ran nothing any more.
fn chain() -> Vec<Point> {
    vec![
        behind("60", session("61"), 900),
        behind("61", session("62"), 1_500),
        behind("62", session("51"), 2_000),
        in_transaction(idle_session("51"), "9001"),
    ]
}

#[test]
fn a_chain_names_everybody_with_what_each_of_them_did() {
    let rows = chain();
    let taken = read(&rows, true, &rows[0].key, None);
    assert_eq!(taken.entries.len(), 4);
    assert_eq!(roles(&taken, Role::Affected), ["60", "62", "61"], "the one the case is about comes first");
    assert_eq!(roles(&taken, Role::HeadBlocker), ["51"]);
    assert_eq!(roles(&taken, Role::IntermediateBlocker), ["62", "61"]);
    assert_eq!(edges(&taken), [("60", Some("61")), ("61", Some("62")), ("62", Some("51"))]);
    let head = taken.get("51").unwrap();
    assert_eq!((head.sightings[0].waited, &head.unseen), (Some(false), &None));
    assert_eq!(head.sightings[0].transaction.as_ref().unwrap().id.as_deref(), Some("9001"));
    assert!(head.statements.is_empty(), "nothing is known of what it ran");
    let middle = &taken.get("62").unwrap().statements;
    assert!(matches!(middle.as_slice(), [DerivedParticipantStatement::Suffered { .. }]), "what it runs waits");
    assert_eq!((taken.omitted_entries, taken.omitted_edges), (0, 0));
}

fn verdict(taken: DerivedParticipants) -> (Status, String) {
    let mut case = WholeCase::default();
    case.merge(taken).unwrap();
    let verdict = case.judge(ANYBODY).verdict;
    (verdict.status, verdict.headline.unwrap().render())
}

/// Who can have a lock is declared once for every engine. What the server started a session for is a part of it, so each
/// of these has to be named by the session that has the lock.
#[test]
fn what_the_server_started_a_blocker_for_is_responsible() {
    use culprit_check_kit::who::LOCK_HOLDER;
    use culprit_protocol::derived_diagnosis::responsibility::Suspect;
    let works = |rows: &[Point], judged: &dyn Fn(crate::case::JudgedCase)| {
        let mut case = WholeCase::default();
        case.merge(read(rows, true, &rows[0].key, None)).unwrap();
        judged(case.judge(LOCK_HOLDER));
    };
    let mut kinds = Vec::new();
    let parts = |suspect: &Suspect| if let Suspect::Part(kind, _) = suspect { Some(*kind) } else { None };
    for kind in LOCK_HOLDER.suspects().iter().filter_map(parts) {
        let mut rows = chain();
        rows[3] = working_for(rows[3].clone(), kind, "nightly");
        works(&rows, &|judged| {
            assert_eq!(judged.verdict.status, Status::PartConfirmed, "{kind:?}");
            let [found] = judged.participants.parts.as_slice() else { panic!("{kind:?}") };
            assert_eq!((found.kind(), found.name(), found.worker()), (kind, "nightly", Some("51")));
        });
        // One that waits for somebody else isn't the end of the chain.
        let mut rows = chain();
        rows[2] = working_for(rows[2].clone(), kind, "nightly");
        works(&rows, &|judged| assert!(judged.participants.parts.is_empty(), "{kind:?}"));
        kinds.push(kind);
    }
    assert!(kinds.len() >= 2, "{kinds:?}");
}

/// The statement in between isn't to blame, but it is why everybody waits who came later.
#[test]
fn a_change_that_waits_for_a_forgotten_transaction_is_said_beside_it() {
    let mut rows = vec![behind("52", session("51"), 0), in_transaction(idle_session("51"), "9001")];
    rows[0].wait.as_mut().unwrap().elapsed_ms = None;
    rows.extend((60..63).map(|id| behind(&id.to_string(), session("52"), 9_000)));
    let (status, headline) = verdict(read(&rows, true, &rows[2].key, None));
    assert_eq!(status, Status::ActorOnly);
    assert_eq!(
        headline,
        "Session 51 kept 4 requests waiting. The longest had waited 9.0 s. 3 of them waited behind Session 52, which was \
         waiting itself."
    );

    // The list has only some of a long queue.
    rows.extend((100..220).map(|id| behind(&id.to_string(), session("52"), 9_000)));
    let (_, headline) = verdict(read(&rows, true, &rows[2].key, None));
    assert!(headline.contains(" At least ") && headline.contains(" of them waited behind Session 52,"), "{headline}");

    // In a short queue for a row, whoever is second waits for the first one.
    let (_, headline) = verdict(read(&chain()[1..], true, &chain()[1].key, None));
    assert!(!headline.contains("behind"), "{headline}");
}

/// Nobody saw who had the lock. Whoever stands in line isn't responsible then either.
#[test]
fn whoever_stands_in_line_is_not_responsible_if_nobody_saw_who_had_the_lock() {
    let mut change = behind("52", session("51"), 9_000);
    change.wait.as_mut().unwrap().owners.clear();
    let rows = [change, behind("60", session("52"), 9_000), behind("61", session("52"), 9_000)];
    let taken = read(&rows, true, &rows[1].key, None);
    assert!(roles(&taken, Role::HeadBlocker).is_empty());
    let mut case = WholeCase::default();
    case.merge(taken).unwrap();
    let judged = case.judge(ANYBODY);
    assert_eq!(judged.verdict.status, Status::Unestablished);
    let blamed = judged.participants.entries.iter().flat_map(|entry| &entry.statements);
    assert_eq!(blamed.filter(|known| matches!(known, DerivedParticipantStatement::Responsible { .. })).count(), 0);
    assert_eq!(judged.verdict.headline, None, "nobody is named");
    let reasons: Vec<_> = judged.verdict.confidence.reasons.iter().map(ToString::to_string).collect();
    assert!(reasons.iter().any(|reason| reason.starts_with("No reading shows who had the lock.")), "{reasons:?}");
}

/// Whoever has had a transaction open for longest only comes first. That alone doesn't make it responsible.
#[test]
fn of_two_who_keep_a_change_waiting_both_are_named_however_old_their_transactions_are() {
    let of_ages = |ages: [u64; 2]| {
        let mut change = behind("52", session("50"), 9_000);
        change.wait.as_mut().unwrap().owners.push(session("51"));
        let mut rows = vec![change];
        for (id, age_ms) in ["50", "51"].into_iter().zip(ages) {
            let row = in_transaction(idle_session(id), &format!("90{id}"));
            rows.push(Point { transaction_age_ms: Some(Counter::new(age_ms)), ..row });
        }
        let taken = read(&rows, true, &rows[0].key, None);
        assert_eq!(roles(&taken, Role::HeadBlocker).len(), 2);
        verdict(taken)
    };
    let (status, headline) = of_ages([600_000, 1_000]);
    assert_eq!(status, Status::ActorOnly);
    assert!(headline.contains("Session 50") && headline.contains("Session 51"), "{headline}");
    assert_eq!(of_ages([1_000, 600_000]).0, status);
}

/// Nobody is named, and it doesn't sound as if all of them waited for one lock.
#[test]
fn a_server_that_does_not_list_such_locks_leaves_a_number_and_the_reason() {
    let owner = || ActivityWaitOwner::Unknown { native_id: "waits".into(), reason: UnknownWaitOwner::NotListed };
    let rows: Vec<_> = (60..64).map(|id| behind(&id.to_string(), owner(), 9_000)).collect();
    let mut case = WholeCase::default();
    case.merge(read(&rows, true, &rows[0].key, None)).unwrap();
    let verdict = case.judge(ANYBODY).verdict;
    assert_eq!(verdict.status, Status::Unestablished);
    assert_eq!(
        verdict.headline.unwrap().render(),
        "4 sessions wait for locks that the server doesn't list, so it isn't known who has them. The longest had waited 9.0 s."
    );
    let reasons: Vec<_> = verdict.confidence.reasons.iter().map(ToString::to_string).collect();
    assert!(reasons.iter().any(|reason| reason.ends_with("that can be for more than one table.")), "{reasons:?}");
}

#[test]
fn a_running_head_shows_its_statement_as_what_it_ran_then_and_not_as_the_cause() {
    let rows = [behind("60", session("51"), 900), request("51")];
    let taken = read(&rows, true, &rows[0].key, None);
    let head = taken.get("51").unwrap();
    assert!(matches!(head.statements.as_slice(), [DerivedParticipantStatement::Current { .. }]));
}

#[test]
fn a_read_that_left_somebody_out_knows_no_head() {
    let rows = chain();
    let taken = read(&rows, false, &rows[0].key, None);
    assert_eq!(roles(&taken, Role::LastKnownBlocker), ["51"]);
    assert_eq!(taken.get("51").unwrap().sightings[0].waited, None);
    assert!(roles(&taken, Role::HeadBlocker).is_empty());
    assert!(taken.misses_waiters && !read(&rows, true, &rows[0].key, None).misses_waiters);
    // Nobody waits for the only one that it lists, so there's no number of those who do.
    let alone = [request("51")];
    assert!(!read(&alone, false, &alone[0].key, None).misses_waiters);
}

/// Everybody who had some took it away from the others. Nothing in a poll says that one of them is responsible.
#[test]
fn a_wait_for_memory_names_who_had_some_and_blames_nobody() {
    let rows =
        [waits_for_memory("60"), with_memory(request("61"), 512), with_memory(request("62"), 4_096), request("63")];
    let taken = read(&rows, true, &rows[0].key, None);
    let ids: Vec<_> = taken.entries.iter().map(DerivedParticipant::id).collect();
    assert_eq!(ids, ["60", "62", "61"], "the one with the most comes first, and nothing is known of 63");
    assert_eq!((roles(&taken, Role::Affected), roles(&taken, Role::Contributor)), (vec!["60"], vec!["62", "61"]));
    assert_eq!((held(&taken, "62"), held(&taken, "61"), held(&taken, "60")), (Some(4_096), Some(512), None));
    assert!(roles(&taken, Role::Holder).is_empty() && taken.edges.is_empty() && taken.shared_waits.is_empty());
    assert_eq!(taken.counted_ends, [], "everybody is listed");
}

/// The name that the engine has for a request that waits until its client takes rows.
const CLIENT_WAIT: &str = "SENDING_RESULTS";

fn held(taken: &DerivedParticipants, id: &str) -> Option<u64> {
    match taken.get(id)?.sightings[0].held.as_ref()? {
        DerivedHolding::Measured(held) => Some(held.amount.get()),
        DerivedHolding::Concluded(_) | DerivedHolding::NotMeasured | DerivedHolding::OnAffectedObject => None,
    }
}

/// Somebody who stands still until its client reads gives the memory back only if the client does something.
#[test]
fn who_has_memory_while_its_client_does_not_read_holds_the_others_up() {
    let mut idle = with_memory(request("61"), 512);
    waits_on(&mut idle, vec![]);
    idle.wait.as_mut().unwrap().native_type = Some(CLIENT_WAIT.into());
    let rows = [waits_for_memory("60"), idle, with_memory(request("62"), 4_096)];
    let rules = WaitRules { client_output: &[CLIENT_WAIT], ..WaitRules::NONE };
    let holders = |rules: &WaitRules| {
        let taken =
            seen(&rows, true, |seen| taking_part(&seen.with_wait_rules(rules), &rows[0].key, None, &ENGINE).unwrap());
        assert_eq!(roles(&taken, Role::Contributor), ["62", "61"]);
        roles(&taken, Role::Holder).into_iter().map(str::to_owned).collect::<Vec<_>>()
    };
    assert_eq!(holders(&rules), ["61"]);
    assert!(holders(&WaitRules::NONE).is_empty(), "nobody says what this wait is");
}

#[test]
fn only_those_in_the_same_queue_took_the_memory_away() {
    let small = || with_memory_in(request("61"), Some("small"), 9_000);
    let named = |rows: &[Point]| {
        let taken = read(rows, true, &rows[0].key, None);
        let of = |role| roles(&taken, role).into_iter().map(str::to_owned).collect::<Vec<_>>();
        (of(Role::Contributor), of(Role::Context))
    };
    let rows = [waits_for_memory("60"), small(), with_memory(request("62"), 512)];
    assert_eq!(named(&rows), (vec!["62".to_owned()], vec![]));
    let unknown =
        |id: &str, bytes| with_memory_in(if bytes == 0 { waits_for_memory(id) } else { request(id) }, None, bytes);
    // Its own queue isn't known, but only one queue has both.
    let rows = [unknown("60", 0), small(), with_memory(request("62"), 512), waits_for_memory("63")];
    assert_eq!(named(&rows).0, ["62"]);
    // Of one of them the server couldn't say it, so it isn't blamed and isn't hidden either.
    let rows = [waits_for_memory("60"), small(), with_memory(request("62"), 512), unknown("65", 700)];
    assert_eq!(named(&rows), (vec!["62".to_owned()], vec!["65".to_owned()]));
    // Nobody knows which of the two it was, or the poll names no queue at all.
    let other = with_memory_in(waits_for_memory("64"), Some("small"), 0);
    let rows = [unknown("60", 0), small(), with_memory(request("62"), 512), waits_for_memory("63"), other];
    assert_eq!(named(&rows), (vec![], vec!["61".to_owned(), "62".to_owned()]));
    let rows = [unknown("60", 0), unknown("61", 512)];
    assert_eq!(named(&rows), (vec![], vec!["61".to_owned()]));
}

/// The server names the queue, something else that it says leads to it, or nobody knows it.
#[test]
fn how_a_queue_is_known_decides_how_certain_the_part_is() {
    let held = |queue: Option<bool>| {
        let queue = queue.map(|is_concluded| MemoryQueue { identity: NativeIdentity::new("large"), is_concluded });
        let rows =
            [with_memory_of(waits_for_memory("60"), queue.clone(), 0), with_memory_of(request("62"), queue, 512)];
        let taken = read(&rows, true, &rows[0].key, None);
        let holder = taken.entries.iter().find(|entry| entry.id() != taken.entries[0].id()).unwrap();
        (holder.is(Role::Contributor), holder.sightings[0].held.clone())
    };
    let part = HeldAmount::new(Counter::new(512), None, HeldUnit::Bytes);
    assert_eq!(held(Some(false)), (true, Some(DerivedHolding::Measured(part.clone()))));
    assert_eq!(held(Some(true)), (true, Some(DerivedHolding::Concluded(part))));
    assert_eq!(held(None), (false, None));
}

#[test]
fn only_a_wait_for_memory_asks_who_had_some() {
    let rows = [behind("60", session("61"), 900), request("61"), with_memory(request("62"), 4_096)];
    let taken = read(&rows, true, &rows[0].key, None);
    assert!(roles(&taken, Role::Context).is_empty() && roles(&taken, Role::Contributor).is_empty());
    assert_eq!(taken.entries.len(), 2);
}

/// The server says only that they wait for memory. That is what they have in common.
#[test]
fn everybody_who_waits_for_memory_takes_part_and_nobody_who_waits_for_something_else() {
    let waited = |id: &str, ms: u64, class: ActivityWaitClass| {
        let mut row = waits_for_memory(id);
        let wait = row.wait.as_mut().unwrap();
        (wait.elapsed_ms, wait.class) = (Some(Counter::new(ms)), Some(class));
        row
    };
    let memory = ActivityWaitClass::ExecutionGrant;
    let rows = [
        waited("60", 10, memory),
        waited("61", 7_000, memory),
        waited("62", 9_000, memory),
        waited("63", 9_500, ActivityWaitClass::CompilationAdmission),
        with_memory(request("64"), 4_096),
    ];
    let listed = |same: Option<&Contended>| {
        let taken = read(&rows, true, &rows[0].key, same);
        assert_eq!(roles(&taken, Role::Contributor), ["64"], "the one who had some");
        roles(&taken, Role::Affected).into_iter().map(str::to_owned).collect::<Vec<_>>()
    };
    assert_eq!(listed(Some(&Contended::Shortage(memory))), ["60", "62", "61"], "the longest wait right after the own");
    assert_eq!(listed(None), ["60"]);
}

#[test]
fn a_crowd_that_waits_for_memory_leaves_room_for_those_who_have_it() {
    let waiting = (0..60).map(|number| waits_for_memory(&(200 + number).to_string()));
    let holding = (0..40).map(|number| with_memory(request(&(100 + number).to_string()), 1_000 + number));
    let rows: Vec<_> = waiting.chain(holding).collect();
    let memory = Contended::Shortage(ActivityWaitClass::ExecutionGrant);
    let taken = read(&rows, true, &rows[0].key, Some(&memory));
    assert_eq!(taken.entries.len() + taken.omitted_entries as usize, rows.len());
    assert_eq!(taken.entries[0].id(), "200");
    let holding = roles(&taken, Role::Contributor);
    assert_eq!((holding.len(), holding[0]), (LARGEST, "139"));
    assert!(roles(&taken, Role::Affected).len() > 1);
}

/// A few hold most of the memory. The case has room for them, and counts the others.
#[test]
fn a_crowd_with_memory_is_counted_and_the_largest_stay() {
    let others = (0..40).map(|number| with_memory(request(&(100 + number).to_string()), 1_000 + number));
    let rows: Vec<_> = std::iter::once(waits_for_memory("60")).chain(others).collect();
    let taken = read(&rows, true, &rows[0].key, None);
    assert_eq!(taken.entries.len() + taken.omitted_entries as usize, rows.len());
    assert!(taken.get("139").is_some() && taken.get("100").is_none(), "{:?}", roles(&taken, Role::Contributor));
    let [counted] = &taken.counted_ends[..] else { panic!("{:?}", taken.counted_ends) };
    let together = counted.together.as_ref().map(|held| held.amount.get());
    assert_eq!((counted.role, counted.count, together), (Role::Contributor, 40, Some((1_000..1_040).sum())));
}

/// The poll has room for some of them, and says how much the others had.
#[test]
fn those_whom_the_poll_only_counted_are_part_of_the_count() {
    let rows = [waits_for_memory("60"), with_memory(request("61"), 4_096)];
    let counted = |queue: &str, at_least| {
        let unlisted = UnlistedReservations::of(&NativeIdentity::new(queue), [300, 200].map(Counter::new));
        let gap = UnlistedQueryMemory {
            counted: unlisted.into_iter().collect(),
            at_least,
            others_are_hidden: false,
            unread_queues: None,
        };
        let gap = gap.gap();
        let look = |seen: SeenAt<'_, '_, Point>| {
            taking_part(&SeenAt { query_memory: gap.as_ref(), ..seen }, &rows[0].key, None, &ENGINE).unwrap()
        };
        let taken = seen(&rows, true, look);
        let numbers = |one: &DerivedEndCount| (one.count, one.together.as_ref().unwrap().amount.get(), one.at_least);
        taken.counted_ends.iter().map(numbers).collect::<Vec<_>>()
    };
    assert_eq!(counted(QUEUE, false), [(3, 4_596, false)]);
    assert_eq!(counted(QUEUE, true), [(3, 4_596, true)]);
    assert_eq!(counted("small", false), [], "they had memory of another queue");
}

/// A request that writes and has to wait, because the server limits how much log the database writes in a second. Its open
/// transaction has written so much, and `alone` if the server opened it for this one statement.
fn waits_for_log(id: &str, bytes: u64, alone: bool) -> Point {
    let mut row = waits_for_memory(id);
    let wait = row.wait.as_mut().unwrap();
    (wait.native_type, wait.class) = (Some("LOG_RATE".into()), Some(ActivityWaitClass::LogRateGovernance));
    row.query_hash = Some(format!("hash-{id}"));
    with_log(row, bytes, alone)
}

const LOG_RATE: Contended = Contended::Shortage(ActivityWaitClass::LogRateGovernance);

#[test]
fn whoever_wrote_a_good_part_of_the_log_and_goes_on_is_named_for_a_limited_log_rate() {
    let much = 50 * MUCH_LOG;
    let rows = [
        waits_for_log("60", 2_000, true),
        waits_for_log("61", much, true),
        waits_for_log("62", much, false),
        with_log(request("63"), 9 * MUCH_LOG, false),
        with_log(idle_session("64"), 900 * MUCH_LOG, false),
        with_log(request("65"), MUCH_LOG - 1, false),
        request("66"),
    ];
    let taken = read(&rows, true, &rows[0].key, Some(&LOG_RATE));
    let ids: Vec<_> = taken.entries.iter().map(DerivedParticipant::id).collect();
    assert_eq!(ids, ["60", "61", "62", "64", "63"], "those who go on writing, and then who had written the most");
    assert_eq!(roles(&taken, Role::Affected), ["60", "61", "62"]);
    assert_eq!(roles(&taken, Role::Contributor), ["61", "62"]);
    assert_eq!(roles(&taken, Role::Context), ["64", "63"], "nothing shows that these two write now");
    let log = |id| taken.get(id).unwrap().sightings[0].transaction.as_ref().unwrap().log_bytes.map(Counter::get);
    assert_eq!([log("60"), log("61"), log("64")], [Some(2_000), Some(much), Some(900 * MUCH_LOG)]);
    let whys = |id| match &taken.get(id).unwrap().statements[..] {
        [DerivedParticipantStatement::Supported { support, .. }] => support.iter().map(|one| one.why.clone()).collect(),
        [DerivedParticipantStatement::Suffered { .. }] => Vec::new(),
        other => panic!("{other:?}"),
    };
    assert!(whys("60").is_empty(), "a normal small change");
    assert_eq!(whys("61"), [DerivedStatementSupport::WritesLogAlone]);
    assert_eq!(whys("62"), [DerivedStatementSupport::WritesLog], "an earlier statement can have written it");
    let mut case = WholeCase::default();
    case.merge(taken).unwrap();
    assert_eq!(case.judge(ANYBODY).verdict.status, Status::CandidatesOnly);
}

/// Each of them is a normal small change, or a small part of what all of them write.
#[test]
fn many_small_writers_are_no_reason_one_by_one() {
    let blamed = |bytes: &[u64]| {
        let one = |(number, bytes): (usize, &u64)| waits_for_log(&(60 + number).to_string(), *bytes, true);
        let rows: Vec<_> = bytes.iter().enumerate().map(one).collect();
        let taken = read(&rows, true, &rows[0].key, Some(&LOG_RATE));
        assert_eq!(roles(&taken, Role::Affected).len(), bytes.len());
        roles(&taken, Role::Contributor).len()
    };
    assert_eq!(blamed(&[MUCH_LOG - 1]), 0);
    assert_eq!(blamed(&[MUCH_LOG]), 1);
    assert_eq!(blamed(&[5 * MUCH_LOG; 10]), 10);
    assert_eq!(blamed(&[5 * MUCH_LOG; 11]), 0);
}

#[test]
fn only_a_wait_for_the_log_rate_asks_who_wrote_log() {
    let big = |id| waits_for_log(id, 50 * MUCH_LOG, true);
    let rows = [waits_for_memory("60"), big("61"), with_log(request("62"), 50 * MUCH_LOG, true)];
    let taken = read(&rows, true, &rows[0].key, Some(&Contended::Shortage(ActivityWaitClass::ExecutionGrant)));
    assert_eq!((taken.entries.len(), roles(&taken, Role::Contributor)), (1, vec![]));
}

#[test]
fn a_crowd_that_waits_for_the_log_rate_leaves_room_for_who_wrote_the_most() {
    let mut rows: Vec<_> = (0..60).map(|number| waits_for_log(&(200 + number).to_string(), 2_000, true)).collect();
    let mut last = waits_for_log("300", 90 * MUCH_LOG, true);
    last.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(1));
    rows.push(last);
    let taken = read(&rows, true, &rows[0].key, Some(&LOG_RATE));
    assert_eq!([taken.entries[0].id(), taken.entries[1].id()], ["200", "300"]);
    assert_eq!(taken.entries.len() + taken.omitted_entries as usize, rows.len());
}

/// Nobody moves up to the head of the chain because the real one is missing.
#[test]
fn eighteen_sessions_behind_one_that_no_login_sees_keep_it_as_the_blocker() {
    let waits = |id: u32| {
        let latch = if id < 63 { "PAGE_SHARED" } else { "PAGE_EXCLUSIVE" };
        on_page(behind(&id.to_string(), invisible("1200"), u64::from(id)), "2:1:128", latch)
    };
    let rows: Vec<_> = (60..78).map(waits).collect();
    let taken = read(&rows, true, &rows[4].key, Some(&same_page("2:1:128")));
    assert_eq!((taken.entries.len(), roles(&taken, Role::Affected).len(), taken.edges.len()), (19, 18, 18));
    assert_eq!(taken.entries[0].id(), "64");
    assert!(roles(&taken, Role::HeadBlocker).is_empty() && roles(&taken, Role::IntermediateBlocker).is_empty());
    let [blocker] = roles(&taken, Role::LastKnownBlocker)[..] else { panic!("one blocker") };
    let blocker = taken.get(blocker).unwrap();
    assert_eq!((blocker.id(), &blocker.unseen), ("1200", &Some(DerivedUnseen::NotVisible)));
    assert!(blocker.sightings.is_empty() && blocker.statements.is_empty());
    let [shared] = taken.shared_waits.as_slice() else { panic!("one page") };
    assert_eq!((&shared.waited_for, shared.longest_ms), (&same_page("2:1:128"), Some(Counter::new(77))));
    let counted: Vec<_> = shared.by_type.iter().map(|one| (one.wait_type.as_str(), one.waiters)).collect();
    assert_eq!(counted, [("PAGE_EXCLUSIVE", 15), ("PAGE_SHARED", 3)]);
}

#[test]
fn a_blocker_without_a_row_says_whether_the_read_found_its_session() {
    let unseen = |owner: ActivityWaitOwner| {
        let rows = [behind("60", owner, 900)];
        read(&rows, true, &rows[0].key, None).get("51").unwrap().unseen.clone()
    };
    assert_eq!(unseen(invisible("51")), Some(DerivedUnseen::NotVisible));
    assert_eq!(unseen(session("51")), Some(DerivedUnseen::NotListed));
    let rows = [behind("60", session("51"), 900), request("51")];
    assert_eq!(read(&rows, true, &rows[0].key, None).get("51").unwrap().unseen, None);
}

#[test]
fn a_blocker_that_the_server_withholds_says_whose_it_is_whoever_of_its_waiters_was_told() {
    let withheld = DerivedUnseen::Withheld { user: Some("payroll".into()), application: Some("nightly".into()) };
    let told = |id: &str| behind_unseen(behind(id, invisible("51"), 900), "51", withheld.clone());
    let plain = |id: &str| behind(id, invisible("51"), 950);
    for rows in [[told("60"), plain("61")], [plain("60"), told("61")]] {
        let taken = read(&rows, true, &rows[0].key, None);
        assert_eq!(taken.get("51").unwrap().unseen.as_ref(), Some(&withheld));
    }
}

#[test]
fn a_transaction_without_a_session_says_why_if_the_server_did() {
    let owner = |id: &str| ActivityWaitOwner::Transaction { native_id: id.into(), owner: TransactionWaitOwner::Active };
    let elsewhere = DerivedUnseen::OnNode { node: "node-2".into() };
    let rows = [behind("60", owner("77"), 900), behind_unseen(behind("61", owner("77"), 950), "77", elsewhere.clone())];
    let taken = read(&rows, true, &rows[0].key, None);
    let [blocker] = roles(&taken, Role::LastKnownBlocker)[..] else { panic!("one blocker") };
    assert_eq!(taken.get(blocker).unwrap().unseen, Some(elsewhere));
    let rows = [behind_unseen(behind("60", owner("77"), 900), "78", DerivedUnseen::NoSessionShowsIt)];
    let taken = read(&rows, true, &rows[0].key, None);
    let not_said = Some(DerivedUnseen::SessionNotKnown);
    assert_eq!(taken.entries[1].unseen, not_said, "the server said the other thing of another transaction");
}

#[test]
fn a_session_whose_waiters_are_only_counted_is_the_head_and_says_how_many_there_are() {
    let rows = [waited_for(in_transaction(idle_session("51"), "9001"), 14, 40_000), waited_for(request("70"), 0, 0)];
    let taken = read(&rows, true, &rows[0].key, None);
    assert_eq!((taken.entries.len(), roles(&taken, Role::HeadBlocker)), (1, vec!["51"]));
    let waiters = taken.entries[0].sightings[0].waiters.unwrap();
    assert_eq!((waiters.at_least, waiters.longest_ms), (14, Some(Counter::new(40_000))));
    assert!(taken.edges.is_empty() && taken.omitted_edges == 0);
}

#[test]
fn a_concluded_blocker_is_never_told_as_one_that_the_server_named() {
    for (status, concluded) in [
        (ActivityBlockingStatus::Concluded, DerivedWaitBasis::Concluded),
        (ActivityBlockingStatus::OnlyCandidate, DerivedWaitBasis::OnlyCandidate),
    ] {
        let mut rows = [behind("60", session("51"), 900), behind("61", session("51"), 800), idle_session("51")];
        rows[1].blocking_status = status;
        let taken = read(&rows, true, &rows[0].key, None);
        let basis = |id: &str| taken.edges.iter().find(|edge| edge.waiter == id).unwrap().basis;
        assert_eq!((basis("60"), basis("61")), (DerivedWaitBasis::EngineReported, concluded));
    }
}

/// A lock stays with its transaction. A page doesn't, so a session that runs nothing can't have it.
#[test]
fn a_session_that_runs_nothing_is_named_for_a_page_and_not_taken_for_its_holder() {
    let page = |id: &str| on_page(behind(id, session("51"), 10), "2:1:128", "PAGE_SHARED");
    let lock = behind("61", session("51"), 10);
    for (waiters, named, role) in [
        (vec![page("60")], idle_session("51"), Role::Context),
        (vec![page("60"), page("61")], idle_session("51"), Role::Context),
        (vec![page("60")], request("51"), Role::HeadBlocker),
        (vec![page("60"), lock.clone()], idle_session("51"), Role::HeadBlocker),
        (vec![lock], idle_session("51"), Role::HeadBlocker),
    ] {
        let rows: Vec<_> = waiters.into_iter().chain([named]).collect();
        let taken = read(&rows, true, &rows[0].key, None);
        assert_eq!(taken.get("51").unwrap().all_roles(), [role].into(), "{rows:?}");
        assert_eq!(taken.edges.len(), rows.len() - 1, "whom the server named is still told");
    }
}

/// Others wait for the page too, and no wait connects them.
#[test]
fn everybody_who_waits_for_the_page_takes_part_and_nobody_else() {
    let waits = |id: &str, on: &str| {
        let mut row = on_page(behind(id, session("51"), 10), on, "PAGE_SHARED");
        row.wait.as_mut().unwrap().owners.clear();
        row
    };
    let rows = [waits("60", "2:1:128"), waits("61", "2:1:128"), waits("62", "2:1:900"), request("70")];
    let taken = read(&rows, true, &rows[0].key, Some(&same_page("2:1:128")));
    assert_eq!(roles(&taken, Role::Affected), ["60", "61"]);
    assert_eq!((taken.entries.len(), taken.edges.len(), taken.shared_waits.len()), (2, 0, 1));
}

#[test]
fn a_request_that_waits_for_nobody_takes_part_alone() {
    let rows = [request("60"), request("61")];
    let taken = read(&rows, true, &rows[0].key, None);
    assert_eq!(roles(&taken, Role::Affected), ["60"]);
    assert_eq!(taken.entries.len(), 1);
}

#[test]
fn a_server_that_does_not_know_the_blocker_leaves_the_end_of_the_wait_open() {
    let owner = ActivityWaitOwner::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::Other };
    let rows = [behind("60", owner, 900)];
    let taken = read(&rows, true, &rows[0].key, None);
    assert_eq!(taken.entries.len(), 1);
    assert_eq!(edges(&taken), [("60", None)]);
}

/// Which of its two requests the others wait for isn't known, so neither statement stands next to the blocker.
#[test]
fn a_blocker_that_runs_two_requests_lends_the_statement_of_neither() {
    let mut second = request("51");
    second.key.request.as_mut().unwrap().generation = "request-51-b".into();
    second.key.request.as_mut().unwrap().id = "2".into();
    let mut rows = [behind("60", session("51"), 900), request("51"), second];
    let client = ActivityClient { application: Some("shop".into()), user: Some("app".into()), host: None };
    (rows[1].client, rows[2].client) = (Some(client.clone()), Some(client));
    let taken = read(&rows, true, &rows[0].key, None);
    let blocker = taken.get("51").unwrap();
    assert!(blocker.is(Role::HeadBlocker) && blocker.statements.is_empty() && blocker.unseen.is_none());
    assert_eq!(blocker.client, rows[1].client);
    let [whole] = blocker.sightings.as_slice() else { panic!("{:?}", blocker.sightings) };
    assert_eq!((whole.waited, whole.state), (Some(false), Some(DerivedSessionState::Running)));
    let mut case = WholeCase::default();
    case.merge(taken).unwrap();
    assert_eq!(case.judge(ANYBODY).verdict.status, Status::ActorOnly);

    // A read that left somebody out doesn't know whether one of the requests waited.
    let taken = read(&rows, false, &rows[0].key, None);
    let blocker = taken.get("51").unwrap();
    assert!(blocker.is(Role::LastKnownBlocker) && blocker.sightings[0].waited.is_none());

    // One of them waits itself, and that is the one that is counted.
    waits_on(&mut rows[2], vec![session("62")]);
    rows[2].client = None;
    let taken = read(&rows, true, &rows[0].key, None);
    let blocker = taken.entries.iter().find(|one| one.is(Role::IntermediateBlocker)).unwrap();
    assert!(blocker.sightings.is_empty() && blocker.client.is_none(), "{blocker:?}");
    WholeCase::default().merge(taken).unwrap();
}

#[test]
fn a_hundred_waiters_leave_room_for_the_head_and_are_counted() {
    let mut rows: Vec<_> = (100..200).map(|id| behind(&id.to_string(), session("51"), id)).collect();
    rows.push(in_transaction(idle_session("51"), "9001"));
    let taken = read(&rows, true, &rows[0].key, None);
    assert_eq!(taken.entries.len() + taken.omitted_entries as usize, 101);
    assert_eq!(taken.edges.len() + taken.omitted_edges as usize, 100);
    assert_eq!((taken.entries[0].id(), taken.entries[1].id(), taken.entries[2].id()), ("100", "51", "199"));
    assert_eq!(taken.edges.len(), taken.entries.len() - 1, "every listed waiter keeps its edge");
}

#[test]
fn long_statements_are_cut_before_anybody_is_left_out() {
    let long = |id: u32| {
        let mut row = behind(&id.to_string(), session("51"), 900);
        row.statement = DefinitionPayload::from_redacted_text("SELECT 1 ".repeat(900));
        row
    };
    let rows: Vec<_> = (60..90).map(long).chain([request("51")]).collect();
    let taken = read(&rows, true, &rows[0].key, None);
    assert_eq!(roles(&taken, Role::HeadBlocker), ["51"]);
    assert_eq!((taken.entries.len(), taken.omitted_entries, taken.shortens_texts), (31, 0, true));
    let texts = taken.entries.iter().flat_map(|one| &one.statements).map(|one| &one.statement().sql);
    let (cut, whole): (Vec<_>, Vec<_>) = texts.partition(|sql| sql.is_cut());
    assert!(!cut.is_empty() && !whole.is_empty(), "only as many as have to be");
    assert!(cut.iter().all(|sql| sql.shown_text().unwrap().starts_with("SELECT 1 SELECT 1")));
}

#[test]
fn a_transaction_that_began_before_its_request_says_so() {
    let head_began = |mut head: Point, age: Option<u64>| {
        head.transaction_age_ms = age.map(Counter::new);
        let rows = [behind("60", session("51"), 900), head];
        let taken = read(&rows, true, &rows[0].key, None);
        taken.get("51").unwrap().sightings[0].transaction.as_ref().unwrap().began
    };
    let began = |age| head_began(in_transaction(request("51"), "9001"), age);
    assert_eq!(began(Some(9_000)), Some(DerivedTransactionStart::BeforeRequest));
    assert_eq!(began(Some(1_000)), Some(DerivedTransactionStart::DuringRequest));
    assert_eq!((began(Some(4_000)), began(None)), (None, None));
    assert_eq!((began(Some(4_010)), began(Some(3_990))), (None, None), "the server rounds both times");

    let mut idle = in_transaction(idle_session("51"), "9001");
    idle.last_request_age_ms = Some(Counter::new(4_000));
    assert_eq!(head_began(idle.clone(), Some(9_000)), Some(DerivedTransactionStart::BeforeRequest));
    assert_eq!(head_began(idle, Some(3_000)), Some(DerivedTransactionStart::DuringRequest));
}

/// The poll of an engine that names no blocker, and the later question that does.
#[test]
fn a_blocker_that_only_one_of_two_readings_names_is_in_the_case_whichever_came_first() {
    let waits = |owners: Vec<ActivityWaitOwner>| {
        let mut row = request("60");
        waits_on(&mut row, owners);
        let rows = [row, request("51")];
        read(&rows, true, &rows[0].key, None)
    };
    let (nameless, named) = (waits(vec![]), waits(vec![session("51")]));
    let edges = |readings: [&DerivedParticipants; 2]| {
        let mut case = WholeCase::default();
        readings.into_iter().for_each(|reading| case.merge(reading.clone()).unwrap());
        case.judge(ANYBODY).participants.edges.len()
    };
    assert_eq!((edges([&nameless, &named]), edges([&named, &nameless])), (1, 1));
    assert_eq!((edges([&nameless, &nameless]), edges([&named, &named])), (0, 1));
}

fn without_text(mut row: Point) -> Point {
    row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    row
}

/// The first row is the one that the question is about. Every answer is a text.
fn asked(rows: &[Point], answers: &[(&Point, &str)]) -> ActivityBlockingFocusResult<Point> {
    let mut result = focus_on(&rows[0]);
    let answer = |(row, text): &(&Point, &str)| {
        let text = DefinitionPayload::from_redacted_text((*text).to_string());
        let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        let batch = |text| RequestCode {
            identity: CodeIdentity::new(NativeIdentity::new("last-batch")),
            content: CodeContent::Batch { text },
            phase: CodePhase::Unknown,
        };
        let (statement, code) = if row.idle { (missing, Some(batch(text))) } else { (text, None) };
        ChainAnswer { statement, code, ..ChainAnswer::about(&ChainMember::of(row)) }
    };
    result.chain.answers = answers.iter().map(answer).collect();
    result
}

fn read_with(rows: &[Point], result: &ActivityBlockingFocusResult<Point>) -> DerivedParticipants {
    read_after(rows, &[(result, &[])])
}

/// The read after the poll, in which the server was asked about the chain.
fn follow_up() -> DiagnosticCaptureRef {
    capture("follow-up")
}

/// Several follow-ups, each with the rows that it still found.
fn read_after(rows: &[Point], reads: &[(&ActivityBlockingFocusResult<Point>, &[Point])]) -> DerivedParticipants {
    let capture = follow_up();
    let reads: Vec<_> = reads.iter().map(|(result, found)| chain_read(result, found, &capture)).collect();
    seen(rows, true, |seen| taking_part(&seen.with_answers(&reads), &rows[0].key, None, &ENGINE).unwrap())
}

fn shown<'t>(taken: &'t DerivedParticipants, id: &str) -> Option<&'t str> {
    let [only] = taken.get(id).unwrap().statements.as_slice() else { return None };
    let batch = only.statement().code.as_ref().and_then(RequestCode::batch);
    text_of(&only.statement().sql).or(batch.and_then(text_of))
}

#[test]
fn a_follow_up_adds_the_texts_of_what_the_poll_only_named() {
    let blocker = after_request(idle_session("51"), "10:58", "10:59");
    let rows = [without_text(behind("60", session("51"), 900)), blocker];
    assert_eq!(shown(&read(&rows, true, &rows[0].key, None), "60"), None);
    let result = asked(&rows, &[(&rows[0], "UPDATE orders"), (&rows[1], "UPDATE orders; WAIT")]);
    let taken = read_with(&rows, &result);
    assert_eq!(shown(&taken, "60"), Some("UPDATE orders"));
    assert_eq!(shown(&taken, "51"), Some("UPDATE orders; WAIT"));
    let last = &taken.get("51").unwrap().statements;
    assert!(matches!(last.as_slice(), [DerivedParticipantStatement::Previous { .. }]), "it proves nothing");
    assert!(!last[0].statement().sql.is_available(), "a whole batch isn't the statement");
}

/// The same session can have been asked about in a later poll, when it already did something else.
#[test]
fn a_text_never_belongs_to_another_statement_of_the_same_session() {
    let opened = [
        without_text(behind("60", session("51"), 900)),
        without_text(behind("61", session("51"), 800)),
        after_request(idle_session("51"), "10:58", "10:59"),
    ];
    let mut later = opened.clone();
    later[1].statement_identity = Some(NativeIdentity::new("the-next-one"));
    later[2] = after_request(idle_session("51"), "11:01", "11:02");
    let texts = [(&later[0], "UPDATE orders"), (&later[1], "DELETE orders"), (&later[2], "INSERT orders")];
    let taken = read_with(&opened, &asked(&later, &texts));
    assert_eq!(shown(&taken, "60"), Some("UPDATE orders"));
    assert_eq!((shown(&taken, "61"), shown(&taken, "51")), (None, None));
}

#[test]
fn a_reused_statement_location_cannot_lend_new_sql_to_an_older_request() {
    let mut opened = [without_text(behind("60", session("51"), 900)), without_text(request("51"))];
    opened[1].query_hash = Some("0000000000000001".into());
    let mut later = opened.clone();
    later[1].query_hash = Some("0000000000000002".into());
    let answer = asked(&later, &[(&later[1], "DELETE orders")]);
    let changed = read_with(&opened, &answer);
    assert_eq!(shown(&changed, "51"), None);
    later[1].statement = DefinitionPayload::from_redacted_text("DELETE orders".into());
    let observed = read_after(&opened, &[(&asked(&later, &[]), &later)]);
    assert_eq!(shown(&observed, "51"), None);
    let valid = asked(&opened, &[(&opened[1], "UPDATE orders")]);
    let taken = read_after(&opened, &[(&answer, &[]), (&valid, &[])]);
    assert_eq!(shown(&taken, "51"), Some("UPDATE orders"));
}

/// The first question found the head and the second one others. What it said of the head doesn't get lost.
#[test]
fn a_later_answer_adds_to_the_first_and_never_takes_a_text_away() {
    let rows = [
        without_text(behind("60", session("51"), 900)),
        without_text(behind("61", session("51"), 800)),
        after_request(idle_session("51"), "10:58", "10:59"),
    ];
    let mut second = rows.clone();
    second[2] = after_request(idle_session("51"), "11:01", "11:02");
    let first = asked(&rows, &[(&rows[2], "UPDATE orders; WAIT")]);
    let second = asked(&second, &[(&second[1], "DELETE orders"), (&second[2], "SELECT 1")]);
    let taken = read_after(&rows, &[(&first, &[]), (&second, &[])]);
    assert_eq!((shown(&taken, "51"), shown(&taken, "61")), (Some("UPDATE orders; WAIT"), Some("DELETE orders")));

    // A session that still took part shows its text in its own row. A later question found it gone.
    let mut found = rows[0].clone();
    found.statement = DefinitionPayload::from_redacted_text("UPDATE orders".into());
    let nothing = asked(&rows, &[]);
    let taken = read_after(&rows, &[(&nothing, std::slice::from_ref(&found)), (&nothing, &[])]);
    assert_eq!(shown(&taken, "60"), Some("UPDATE orders"));
}

fn on_lock(mut row: Point, id: &str) -> Point {
    let resource = ObservedWaitResource { kind: WaitResourceKind::DataLock, native: NativeIdentity::new(id) };
    row.wait.as_mut().unwrap().identified_resources = vec![resource];
    row
}

/// The later reading saw that this transaction still had the lock. The server didn't list its mode.
fn held_in(transaction: &str) -> HeldLock {
    HeldLock {
        seen_at: "2026-11-13T11:00:01Z".into(),
        transaction: transaction.into(),
        resource: ObservedWaitResource {
            kind: WaitResourceKind::DataLock,
            native: NativeIdentity::new("the procedure"),
        },
        mode: None,
    }
}

/// The first two of `rows` wait, and the follow-up says what the first one waited for and how the last one held it.
fn named(rows: &[Point], held: Option<(&str, bool)>) -> DerivedParticipants {
    named_as("shop.place_order", DerivedObjectKind::Procedure, rows, held)
}

fn named_as(name: &str, kind: DerivedObjectKind, rows: &[Point], held: Option<(&str, bool)>) -> DerivedParticipants {
    let end = rows.last().unwrap();
    let mut result = asked(rows, &[]);
    let waited_for = Some(LockedObject {
        resource: rows[0].wait.as_ref().unwrap().identified_resources[0].clone(),
        name: name.into(),
        index: None,
        kind: Some(kind),
        seen_at: "2026-11-13T11:00:02Z".into(),
    });
    result.chain.answers.push(ChainAnswer { waited_for, ..ChainAnswer::about(&ChainMember::of(&rows[0])) });
    if let Some((native, changes_object)) = held {
        let mode = Some(HeldLockMode { native: native.into(), changes_object });
        let held = Some(HeldLock { mode, ..held_in("9001") });
        result.chain.answers.push(ChainAnswer { held, ..ChainAnswer::about(&ChainMember::of(end)) });
    }
    let taken = read_with(rows, &result);
    assert!(taken.is_valid());
    taken
}

fn at_client(id: u32, host: &str, runs: &str) -> Point {
    let mut row = behind(&id.to_string(), session("51"), 1_900);
    row.waiting_on_lock = Some(false);
    let wait = row.wait.as_mut().unwrap();
    (wait.native_type, wait.owners) = (Some("CLIENT_WRITE".into()), vec![]);
    row.client =
        Some(ActivityClient { application: Some("driver".into()), user: Some("shop".into()), host: Some(host.into()) });
    row.statement_identity = Some(NativeIdentity::new(runs));
    row
}

/// Two services can have the same name, because it is the one of their driver.
#[test]
fn a_case_of_a_client_counts_all_its_requests_and_lists_every_host_and_every_statement() {
    let mut rows: Vec<_> = (100..580).map(|id| at_client(id, "app-1", "A")).collect();
    rows.push(at_client(900, "app-2", "A"));
    rows.push(at_client(901, "app-2", "B"));
    let mut slow = at_client(902, "app-3", "C");
    slow.client.as_mut().unwrap().application = Some("reports".into());
    rows.push(slow);
    let client = Contended::Client(rows[7].wait_for_client().unwrap());
    let taken = read(&rows, true, &rows[7].key, Some(&client));
    let listed: Vec<_> = taken.entries.iter().map(DerivedParticipant::id).collect();
    assert_eq!(listed[..4], ["107", "900", "901", "100"]);
    assert!(!listed.contains(&"902"), "another application");
    assert_eq!(taken.entries.len() + taken.omitted_entries as usize, 482);
    let [shared] = taken.shared_waits.as_slice() else { panic!("one client") };
    assert_eq!((&shared.waited_for, shared.by_type[0].waiters), (&client, 482));
    assert_eq!(shared.longest_ms, None, "the server started this wait again");
    assert_eq!(shared.evidence, [receipt(&rows[7])]);
}

#[test]
fn a_client_is_named_for_its_only_request_and_not_in_the_case_of_another_wait() {
    let rows = [at_client(60, "app-1", "A"), behind("61", session("60"), 900)];
    let client = Contended::Client(rows[0].wait_for_client().unwrap());
    let taken = read(&rows, true, &rows[0].key, Some(&client));
    assert_eq!(taken.shared_waits[0].by_type[0].waiters, 1, "61 waits for the lock of 60");
    assert_eq!(taken.entries.len(), 2);
    assert!(read(&rows, true, &rows[1].key, None).shared_waits.is_empty());
}

/// Everybody waits for the same lock, and only the first one names the session that has it.
#[test]
fn everybody_who_waits_for_an_object_learns_its_name_and_that_somebody_changes_it() {
    let first = on_lock(behind("60", session("51"), 900), "the procedure");
    let next = on_lock(behind("61", session("60"), 800), "the procedure");
    let rows = [first, next, request("51")];
    for (held, changed) in
        [(Some(("EXCLUSIVE", true)), Some(true)), (Some(("SHARED", false)), Some(false)), (None, None)]
    {
        let taken = named(&rows, held);
        let [shared] = taken.shared_waits.as_slice() else { panic!("{taken:?}") };
        assert_eq!((shared.by_type[0].waiters, shared.being_changed), (2, changed));
        assert_eq!(shared.object.as_deref(), Some("shop.place_order"));
        assert_eq!(shared.object_kind, Some(DerivedObjectKind::Procedure));
        assert_eq!(shared.object_seen_at.as_deref(), Some("2026-11-13T11:00:02Z"));
        let edge = |waiter: &str| taken.edges.iter().find(|edge| edge.waiter == waiter).unwrap();
        assert_eq!(edge("60").being_changed, changed);
        assert_eq!(edge("60").held_mode.as_deref(), held.map(|(mode, _)| mode));
        assert_eq!(edge("61").object.as_deref(), Some("shop.place_order"));
        assert_eq!((&edge("61").held_mode, edge("61").being_changed), (&None, None), "session 60 has nothing yet");
    }
}

#[test]
fn the_name_of_one_lock_never_goes_to_another() {
    let first = on_lock(behind("60", session("51"), 900), "the procedure");
    let other = on_lock(behind("61", session("51"), 800), "a row");
    let taken = named(&[first, other, request("51")], Some(("EXCLUSIVE", true)));
    let edge = taken.edges.iter().find(|edge| edge.waiter == "61").unwrap();
    assert_eq!((&edge.object, &edge.held_mode, edge.being_changed), (&None, &None, None));
}

/// What the case amounts to once the server said who took the lock of the one at the end of the chain.
fn judged(end: Point, lock: LockTaker) -> (DerivedParticipants, Status) {
    judged_for("the procedure", end, lock)
}

fn judged_for(waited_for: &str, end: Point, lock: LockTaker) -> (DerivedParticipants, Status) {
    let rows = [on_lock(behind("60", session("51"), 900), waited_for), in_transaction(end, "9001")];
    let mut result = asked(&rows, &[(&rows[1], "UPDATE orders")]);
    result.chain.answers[0].held = (!matches!(lock, LockTaker::Unknown { .. })).then(|| held_in("9001"));
    result.chain.answers[0].lock = Some(lock);
    let mut case = WholeCase::default();
    case.merge(read_with(&rows, &result)).unwrap();
    let judged = case.judge(ANYBODY);
    assert!(judged.participants.is_valid());
    (judged.participants, judged.verdict.status)
}

#[test]
fn only_a_statement_that_took_the_lock_is_responsible() {
    let basis = DerivedLockBasis::ServerListed;
    let idle = || after_request(idle_session("51"), "10:58", "10:59");
    for (end, lock, status) in [
        (request("51"), LockTaker::Statement { basis }, Status::StatementConfirmed),
        (request("51"), LockTaker::ProbablyStatement, Status::CandidatesOnly),
        (idle(), LockTaker::LastRequest { basis }, Status::CandidatesOnly),
        (idle(), LockTaker::LastRequestChangesObject, Status::CandidatesOnly),
    ] {
        let (_, other) = judged_for("a row", end.clone(), lock.clone());
        assert_eq!(other, Status::ActorOnly, "the lock that was proven isn't the one that the others wait for");
        let (taken, found) = judged(end, lock.clone());
        assert_eq!(found, status, "{lock:?}");
        assert!(
            taken
                .get("60")
                .unwrap()
                .statements
                .iter()
                .all(|one| { matches!(one, DerivedParticipantStatement::Suffered { .. }) })
        );
    }
}

/// A trigger or a foreign key can lock a table that the text doesn't have. Without a word about it, the answer would look
/// like a contradiction.
#[test]
fn a_lock_that_the_text_of_its_statement_does_not_show_is_explained() {
    let inner = |end: Point, kind: DerivedObjectKind| {
        let rows = [on_lock(behind("60", session("51"), 900), "a row"), end];
        let taken = named_as("shop.orders", kind, &rows, None);
        let [only] = taken.get("51").unwrap().statements.as_slice() else { panic!("{taken:?}") };
        (matches!(only, DerivedParticipantStatement::Responsible { .. }), only.statement().inner_lock.clone())
    };
    let runs = |text: &str| Point { statement: DefinitionPayload::from_redacted_text(text.into()), ..request("51") };
    let table = DerivedObjectKind::Table;
    let unnamed = Some(DerivedInnerLock::Unnamed { object: "shop.orders".into() });
    let deletes = || began_with_request(runs("DELETE FROM customers"));
    assert_eq!(inner(deletes(), table), (true, unnamed.clone()));
    assert_eq!(inner(began_with_request(runs("CALL close_shop()")), table), (true, Some(DerivedInnerLock::Call)));
    assert_eq!(inner(began_with_request(runs("UPDATE orders")), table), (true, None));
    let several = runs("DELETE FROM customers; COMMIT");
    assert_eq!(inner(began_with_request(several), table), (false, unnamed), "one of them took it");

    assert_eq!(inner(deletes(), DerivedObjectKind::Procedure), (true, None), "that isn't a lock on a table");
    assert_eq!(inner(runs("DELETE FROM customers"), table), (false, None), "it isn't said to have taken the lock");
    let mut cut = runs("DELETE FROM customers");
    if let DefinitionPayload::Available { is_cut, .. } = &mut cut.statement {
        *is_cut = true;
    }
    assert_eq!(inner(began_with_request(cut), table).1, None, "the rest can name it");
}

/// The server opened the transaction for what the session runs or ran last, so the same look shows who took the lock.
#[test]
fn a_transaction_that_began_with_its_request_needs_no_second_question() {
    let judge = |end: Point, wait: &dyn Fn(&mut Point)| {
        let mut waiter = behind("60", session("51"), 900);
        wait(&mut waiter);
        let mut case = WholeCase::default();
        case.merge(read(&[waiter.clone(), end], true, &waiter.key, None)).unwrap();
        case.judge(ANYBODY)
    };
    let status = |end, wait: &dyn Fn(&mut Point)| judge(end, wait).verdict.status;
    let for_a_row = |waiter: &mut Point| *waiter = on_lock(waiter.clone(), "a row");
    let runs = |text: &str| {
        let statement = DefinitionPayload::from_redacted_text(text.into());
        began_with_request(Point { statement, ..request("51") })
    };
    assert_eq!(status(runs("UPDATE orders"), &for_a_row), Status::StatementConfirmed);
    let several = runs("BEGIN; UPDATE orders; UPDATE payments");
    assert_eq!(status(several, &for_a_row), Status::CandidatesOnly, "one of them did it");
    assert_eq!(status(without_text(runs("")), &for_a_row), Status::CandidatesOnly, "nobody read how many there are");

    let ended = began_with_request(after_request(idle_session("51"), "10:58", "10:59"));
    assert_eq!(status(ended.clone(), &for_a_row), Status::ActorOnly, "nobody read what it ran last");
    let text = DefinitionPayload::from_redacted_text("BEGIN; UPDATE orders".into());
    let found = judge(Point { previous: Some(PreviousRequest::Statement { text }), ..ended }, &for_a_row);
    assert_eq!(found.verdict.status, Status::CandidatesOnly, "the text can hold more than one statement");
    let ran = &found.participants.get("51").unwrap().statements;
    let [DerivedParticipantStatement::Supported { statement, support }] = ran.as_slice() else { panic!("{ran:?}") };
    assert_eq!(text_of(&statement.sql), Some("BEGIN; UPDATE orders"));
    let basis = DerivedLockBasis::ConcludedFromTransaction;
    assert!(support.iter().any(|reason| reason.why == DerivedStatementSupport::InLastRequest { basis }), "{support:?}");

    assert_eq!(status(request("51"), &for_a_row), Status::ActorOnly, "the transaction is older than its statement");
    let for_a_name = |waiter: &mut Point| waiter.wait.as_mut().unwrap().native_type = Some("NAMED_LOCK".into());
    let named = status(runs("UPDATE orders"), &for_a_name);
    assert_eq!(named, Status::ActorOnly, "a session can have this lock from before its transaction");
    let for_no_lock = |waiter: &mut Point| waiter.waiting_on_lock = Some(false);
    assert_ne!(status(runs("UPDATE orders"), &for_no_lock), Status::StatementConfirmed);
}

/// The row of the poll shows only that the session was there. Who doubts the answer has to find the read that gave it.
#[test]
fn whatever_the_server_said_about_a_lock_names_the_read_in_which_it_said_so() {
    let basis = DerivedLockBasis::ServerListed;
    let concluded = DerivedLockBasis::ConcludedFromTransaction;
    for (end, lock) in [
        (request("51"), LockTaker::Statement { basis }),
        (request("51"), LockTaker::Statement { basis: concluded }),
        (request("51"), LockTaker::ProbablyStatement),
        (after_request(idle_session("51"), "10:58", "10:59"), LockTaker::LastRequest { basis }),
    ] {
        let (taken, _) = judged(end, lock.clone());
        let head = taken.get("51").unwrap();
        let said: Vec<_> = head.statements.iter().flat_map(DerivedParticipantStatement::relations).collect();
        assert!(!said.is_empty() && said.iter().all(|one| one.said_in == Some(follow_up())), "{lock:?}");
        assert!(said.len() == taken.answered_in().filter(|read| **read == follow_up()).count(), "{lock:?}");
    }
}

/// It is the right session, but it already ran something else when somebody asked about its lock.
#[test]
fn a_session_that_has_gone_on_is_named_and_its_new_statement_is_never_blamed() {
    let reason = DerivedUnproven::StatementChanged;
    let (taken, status) = judged(request("51"), LockTaker::Unknown { reason: reason.clone() });
    assert_eq!(status, Status::ActorOnly);
    let head = taken.get("51").unwrap();
    assert!(head.is(Role::HeadBlocker));
    let [unproven] = head.unproven.as_slice() else { panic!("{:?}", head.unproven) };
    assert_eq!((&unproven.reason, unproven.when.as_slice()), (&reason, &[DerivedWhen::look(AT)][..]));
    assert!(matches!(head.statements.as_slice(), [DerivedParticipantStatement::Current { .. }]));
}

/// The poll saw session 61 at the end of the chain. Then somebody asked about it, and it already ran its next statement in
/// another transaction, still in front of the others.
#[test]
fn a_head_that_goes_on_between_the_poll_and_the_read_is_named_without_a_confirmed_statement() {
    let runs = |statement: &str, sql: &str, transaction: &str| {
        let mut head = in_transaction(request("61"), transaction);
        head.statement_identity = Some(NativeIdentity::new(statement));
        head.statement = DefinitionPayload::from_redacted_text(sql.into());
        vec![behind("70", session("61"), 900), head]
    };
    let mut poll = runs("first", "", "9001");
    poll[1] = without_text(poll[1].clone());
    let mut result = asked(&poll, &[(&poll[1], "UPDATE orders")]);
    result.chain.answers[0].lock = Some(LockTaker::Unknown { reason: DerivedUnproven::StatementChanged });
    let first = read_with(&poll, &result);
    let next = runs("next", "DELETE orders", "9002");
    let later = seen(&next, true, |seen| {
        taking_part(&SeenAt { at: "2026-11-13T11:00:01Z", ..seen }, &next[0].key, None, &ENGINE).unwrap()
    });
    assert_eq!((shown(&first, "61"), shown(&later, "61")), (Some("UPDATE orders"), Some("DELETE orders")));
    for readings in [vec![&first, &later], vec![&later, &first], vec![&first]] {
        let mut case = WholeCase::default();
        readings.into_iter().for_each(|taken| case.merge(taken.clone()).unwrap());
        let judged = case.judge(ANYBODY);
        assert_eq!(judged.verdict.status, Status::ActorOnly);
        let head = judged.participants.get("61").unwrap();
        let is_blamed =
            |one: &DerivedParticipantStatement| matches!(one, DerivedParticipantStatement::Responsible { .. });
        assert!(head.is(Role::HeadBlocker) && !head.statements.iter().any(is_blamed));
    }
}

#[test]
fn a_question_names_the_blockers_first_and_has_room_for_twelve() {
    let mut rows = chain();
    rows.extend((70..90).map(|id| behind(&id.to_string(), session("62"), 100)));
    let chain = seen(&rows, true, |seen| rest_of_the_chain(&seen, &rows[0].key, None));
    let ids: Vec<_> = chain.members.iter().map(|member| member.key.session.id.as_str()).collect();
    assert_eq!((ids.len(), &ids[..3]), (MAX_CHAIN_MEMBERS - 1, &["51", "62", "61"][..]));
    assert_eq!(chain.left_out as usize, rows.len() - MAX_CHAIN_MEMBERS, "everybody is named or counted");
    let recorded = |member: &ChainMember| rows.iter().any(|row| ChainMember::of(row) == *member);
    assert!(chain.members.iter().all(recorded), "the poll still shows what the question says of them");
}

#[test]
fn a_question_asks_only_once_about_waiters_that_run_the_same() {
    let same = |id: u32| {
        let mut row = behind(&id.to_string(), session("62"), 100);
        row.statement_identity = Some(NativeIdentity::new("the same update"));
        row
    };
    let mut rows = chain();
    rows.extend((70..90).map(same));
    rows.push(behind("95", session("62"), 1));
    let ids = |rows: &[Point]| {
        let chain = seen(rows, true, |seen| rest_of_the_chain(&seen, &rows[0].key, None));
        chain.members.into_iter().map(|member| member.key.session.id).collect::<Vec<_>>()
    };
    assert_eq!(ids(&rows), ["51", "62", "61", "70", "95"]);
    rows[0].statement_identity = Some(NativeIdentity::new("the same update"));
    assert_eq!(ids(&rows), ["51", "62", "61", "95"], "the request that the question is about runs it too");
}

#[test]
fn the_same_statement_location_requires_a_separate_lookup_for_each_query_hash() {
    let waiter = |id, hash: &str| {
        let mut row = without_text(behind(id, session("51"), 900));
        row.statement_identity = Some(NativeIdentity::new("procedure:offset"));
        row.query_hash = Some(hash.into());
        row
    };
    let rows = [waiter("60", "first"), waiter("61", "second"), waiter("62", "first"), request("51")];
    let chain = seen(&rows, true, |seen| rest_of_the_chain(&seen, &rows[0].key, None));
    let asked_ids: Vec<_> = chain.members.iter().map(|member| member.key.session.id.as_str()).collect();
    assert_eq!(asked_ids, ["51", "61"]);
    let evidence = asked(&rows, &[(&rows[0], "UPDATE orders")]);
    let taken = read_with(&rows, &evidence);
    assert_eq!(shown(&taken, "60"), Some("UPDATE orders"));
    assert_eq!(shown(&taken, "61"), None);
    assert_eq!(shown(&taken, "62"), Some("UPDATE orders"));
}

/// Whoever used up the log rate has to show its SQL, however many wait. So does a large transaction that waits for nothing.
#[test]
fn a_question_about_the_log_rate_has_room_for_who_wrote_the_most() {
    let own_statement = |mut row: Point| {
        row.statement_identity = Some(NativeIdentity::new(format!("statement of {}", row.key.session.id)));
        row
    };
    let mut rows: Vec<_> = (200..260).map(|id: u32| waits_for_log(&id.to_string(), 2_000, true)).collect();
    rows.push(waits_for_log("300", 90 * MUCH_LOG, true));
    let mut runs = waits_for_log("301", 50 * MUCH_LOG, true);
    runs.wait = None;
    rows.push(runs);
    let rows: Vec<_> = rows.into_iter().map(own_statement).collect();
    let chain = seen(&rows, true, |seen| rest_of_the_chain(&seen, &rows[0].key, Some(&LOG_RATE)));
    let ids: Vec<_> = chain.members.iter().map(|member| member.key.session.id.as_str()).collect();
    assert_eq!((ids.len(), &ids[..2]), (MAX_CHAIN_MEMBERS - 1, &["300", "301"][..]));
}

#[test]
fn a_question_about_a_page_names_everybody_who_waits_for_it() {
    let waits = |id: &str, on: &str, statement: &str| {
        let mut row = behind(id, session("1"), 5);
        row.wait.as_mut().unwrap().owners.clear();
        row.statement_identity = Some(NativeIdentity::new(statement));
        on_page(row, on, "PAGELATCH_EX")
    };
    let rows = [
        waits("60", "2:1:122", "own"),
        waits("61", "2:1:122", "first"),
        waits("62", "2:1:122", "first"),
        waits("63", "2:1:122", "second"),
        waits("64", "2:1:4145", "third"),
    ];
    let ids = |same: Option<&Contended>| {
        let others = seen(&rows, true, |seen| rest_of_the_chain(&seen, &rows[0].key, same));
        others.members.into_iter().map(|member| member.key.session.id).collect::<Vec<_>>()
    };
    assert_eq!(ids(Some(&same_page("2:1:122"))), ["61", "63"], "one of those who ran the same is enough");
    assert!(ids(None).is_empty(), "nobody blocks anybody here");
}

#[test]
fn one_text_serves_everybody_who_ran_the_same_statement() {
    let same = |id: &str| {
        let mut row = without_text(behind(id, session("51"), 900));
        row.statement_identity = Some(NativeIdentity::new("the same update"));
        row
    };
    let rows = [same("60"), same("61"), without_text(behind("62", session("51"), 800)), idle_session("51")];
    let result = asked(&rows, &[(&rows[0], "UPDATE orders")]);
    let taken = read_with(&rows, &result);
    assert_eq!((shown(&taken, "60"), shown(&taken, "61")), (Some("UPDATE orders"), Some("UPDATE orders")));
    assert_eq!((shown(&taken, "62"), shown(&taken, "51")), (None, None), "they ran something else, or nothing");
}

#[test]
fn a_request_that_was_over_before_anybody_asked_what_it_ran_says_so_and_nobody_else_does() {
    let nobody_asked = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let was_over = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SessionMovedOn };
    let mut rows = [behind("60", session("51"), 900), request("51")];
    rows.iter_mut().for_each(|row| row.statement = nobody_asked.clone());
    let reasons = |ended: Option<&ActivityKey>, rows: &[Point]| {
        let taken = seen(rows, true, |seen| taking_part(&seen.with_ended_request(ended), &rows[0].key, None, &ENGINE));
        let taken = taken.unwrap();
        ["60", "51"].map(|id| match &taken.get(id).unwrap().statements[..] {
            [one] => one.statement().sql.clone(),
            other => panic!("{other:?}"),
        })
    };
    assert_eq!(reasons(None, &rows), [nobody_asked.clone(), nobody_asked.clone()]);
    assert_eq!(reasons(Some(&rows[0].key), &rows), [was_over, nobody_asked]);
    let sql = DefinitionPayload::from_redacted_text("SELECT 1".into());
    rows[0].statement = sql.clone();
    assert_eq!(reasons(Some(&rows[0].key), &rows)[0], sql, "a text that was read stays");
}
