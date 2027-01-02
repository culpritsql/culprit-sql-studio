use super::*;
use crate::diagnostic_incident::YugabyteDiagnosticIncident;
use culprit_check_kit::incident_limit::LimitedIncident as _;
use culprit_model::DatabaseIdentity;

const NODE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OTHER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const THIRD: &str = "cccccccccccccccccccccccccccccccc";
const FROM: &str = "2026-11-28T12:00:00Z";
const UNTIL: &str = "2026-11-28T12:05:00Z";
const READ: Shown = Shown::Session(YsqlStorageOperation::Read);
const WRITE: Shown = Shown::Session(YsqlStorageOperation::Write);
const FLUSH: Shown = Shown::Session(YsqlStorageOperation::Flush);

fn node(name: &str) -> NodeId {
    NodeId::parse(name).unwrap()
}

fn at(second: u32) -> UtcInstant {
    UtcInstant::parse(&format!("2026-11-28T12:{:02}:{:02}Z", second / 60, second % 60)).unwrap()
}

fn request(number: u32) -> String {
    format!("{number:08x}-1111-2222-3333-444444444444")
}

/// What this node sampled of one of its own requests, between these seconds.
fn sampled(number: u32, shown: Shown, first: u32, last: u32) -> Sampled {
    Sampled {
        node: node(NODE),
        session_on: node(NODE),
        request: request(number),
        query: "-42".into(),
        shown,
        process: matches!(shown, Shown::Session(_)).then_some(4711),
        first: at(first),
        last: at(last),
    }
}

fn on(name: &str, row: Sampled) -> Sampled {
    Sampled { node: node(name), ..row }
}

fn from(name: &str, row: Sampled) -> Sampled {
    Sampled { session_on: node(name), ..row }
}

fn judged(here: Vec<Sampled>, others: OtherNodes) -> Vec<LongWait> {
    long_waits(&node(NODE), 1, here, others)
}

const QUIET: OtherNodes = OtherNodes::not_asked(NotAsked::NotAllowed);

/// Whether all of them together open an incident, and which one.
fn opens(waits: &[LongWait]) -> Vec<YugabyteDiagnosticIncident> {
    let mut all: Vec<YugabyteDiagnosticIncident> = Vec::new();
    for incident in waits.iter().filter_map(LongWait::incident) {
        let extents = waits.iter().filter(|wait| wait.incident().as_ref() == Some(&incident)).map(LongWait::extent);
        let extent = extents.reduce(|one, other| one.and(other)).unwrap();
        if incident.incident_limit().is_reached_by(&extent) && !all.contains(&incident) {
            all.push(incident);
        }
    }
    all
}

fn all_say(seen: Vec<Sampled>) -> OtherNodes {
    OtherNodes { seen, ..OtherNodes::default() }
}

/// One gave no answer, and the others said this.
fn all_but_one_say(silent: &str, seen: Vec<Sampled>) -> OtherNodes {
    let silent = SilentNode { node: silent.into(), asked: "2026-11-28T12:04:00Z".into(), within_ms: Some(1_000) };
    OtherNodes { seen, why_not_all: Some(NotAsked::OnlySilent), silent: vec![silent], ..OtherNodes::default() }
}

fn slow(name: &str) -> YugabyteDiagnosticIncident {
    YugabyteDiagnosticIncident::YsqlStorageWait(SlowStorage { node: name.into() })
}

fn held() -> YugabyteDiagnosticIncident {
    YugabyteDiagnosticIncident::YsqlLockWait(HeldRows { node: NODE.into() })
}

#[test]
fn each_second_with_a_slow_call_counts_once_whichever_request_it_was_for() {
    let two = |second: u32| vec![sampled(1, Shown::SlowStorage, 10, 30), sampled(2, Shown::SlowStorage, 20, second)];
    for (until, slow_ms, opened) in [(39, 29_000, vec![]), (40, 30_000, vec![slow(NODE)])] {
        let waits = judged(two(until), QUIET);
        let expected = WaitedFor::Storage { node: NODE.into(), slow_ms };
        assert!(waits.iter().all(|wait| wait.waited_for == expected), "{waits:?}");
        assert_eq!((waits.len(), opens(&waits)), (2, opened));
    }
    let pauses = (0..6).map(|n| sampled(n + 1, Shown::SlowStorage, n * 40, n * 40 + 5)).collect();
    assert_eq!(opens(&judged(pauses, QUIET)), [slow(NODE)], "six waits of five seconds with time between them");
}

/// The disk is on the node that took the samples of the call, and not where the session is.
#[test]
fn slow_storage_names_its_own_node_also_for_sessions_of_another_one() {
    let waits = judged(vec![from(OTHER, sampled(1, Shown::SlowStorage, 10, 50))], QUIET);
    assert_eq!(opens(&waits), [slow(NODE)]);
    assert_eq!((waits[0].session_on.as_deref(), waits[0].operation), (Some(OTHER), None));

    let session = sampled(1, FLUSH, 10, 51);
    let all = all_say(vec![on(OTHER, sampled(1, Shown::SlowStorage, 10, 50))]);
    let waits = judged(vec![session], all);
    assert_eq!(opens(&waits), [slow(OTHER)]);
    assert_eq!((waits[0].node.as_str(), waits[0].session_on.as_deref()), (NODE, None));
}

/// The samples of a request can come from a process of its session and from others that help it.
#[test]
fn a_wait_names_its_process_only_if_all_samples_of_the_session_have_the_same() {
    let process = |second: Option<u32>| {
        let other = Sampled { process: second, ..sampled(1, FLUSH, 30, 51) };
        judged(vec![sampled(1, FLUSH, 10, 29), other], QUIET)[0].process
    };
    assert_eq!(process(Some(4711)), Some(4711));
    assert_eq!((process(Some(4712)), process(None)), (None, None));
}

/// The node that Culprit reads passes the question on to the slow one.
#[test]
fn an_incident_asks_who_worked_on_the_slow_node_wherever_the_request_came_from() {
    let slow_on = |name: &str| all_say(vec![on(name, sampled(1, Shown::SlowStorage, 10, 50))]);
    let there = judged(vec![sampled(1, FLUSH, 10, 51)], slow_on(OTHER));
    let beside = LongWait {
        waited_for: WaitedFor::Unknown { why: NotAsked::NoAnswer, waited_ms: 41_000, slow_node: Some(OTHER.into()) },
        ..there[0].clone()
    };
    let here = judged(vec![sampled(1, Shown::SlowStorage, 10, 50)], QUIET).remove(0);
    for (wait, slow_node) in [(&there[0], OTHER), (&beside, OTHER), (&here, NODE)] {
        let asked = crate::node_work::NodeWorkRequest::of_wait(wait).unwrap();
        assert_eq!(asked.node, slow_node);
    }
}

/// The server ends each wait after 30 seconds and asks again. Alone, no such call would be long enough.
#[test]
fn the_calls_of_a_request_for_a_row_are_added_up() {
    for (shown, unnamed) in [(WRITE, true), (FLUSH, false), (READ, false)] {
        let mut rows = vec![sampled(1, shown, 10, 40), sampled(1, Shown::HeldRow, 10, 39)];
        assert_eq!(opens(&judged(rows.clone(), QUIET)), []);
        rows.push(sampled(1, Shown::HeldRow, 40, 41));
        let waits = judged(rows, QUIET);
        assert_eq!(waits[0].waited_for, WaitedFor::Row { waited_ms: 30_000 });
        assert_eq!(opens(&waits), [held()]);
        let [Some(wait)] = &waits[0].extent().sampled[..] else { panic!("a poll can have seen it") };
        assert_eq!(wait.session, Some(format!("{NODE}/4711")));
        assert_eq!((&wait.from, &wait.until, wait.can_be_unnamed), (&at(10), &at(41), unnamed));
    }
    let of_others = vec![from(OTHER, sampled(1, Shown::HeldRow, 10, 60))];
    assert_eq!(judged(of_others, QUIET), [], "the node of its session tells of it");
}

/// On a healthy node, a scan of a large table showed the same wait for 54 seconds.
#[test]
fn a_session_that_reads_opens_nothing_and_joins_the_slow_storage_that_others_show() {
    let session = || sampled(1, READ, 0, 54);
    let alone = judged(vec![session()], QUIET);
    let unknown = WaitedFor::Unknown { why: NotAsked::NotAllowed, waited_ms: 54_000, slow_node: None };
    assert_eq!(alone[0].waited_for, unknown);
    assert_eq!((alone[0].incident(), opens(&alone)), (None, vec![]));
    assert_eq!(judged(vec![session()], all_say(vec![])), [], "all nodes were asked, and no call waited");

    let beside = judged(vec![session(), sampled(2, Shown::SlowStorage, 0, 40)], QUIET);
    assert_eq!(beside.iter().map(LongWait::incident).collect::<Vec<_>>(), [Some(slow(NODE)), Some(slow(NODE))]);
    assert_eq!(opens(&beside), [slow(NODE)], "one slow disk is one incident");
    let short = judged(vec![session(), sampled(2, Shown::SlowStorage, 0, 20)], QUIET);
    assert_eq!(opens(&short), [], "its own time doesn't count for the disk");
}

/// Each of the others can only speak for its own storage.
#[test]
fn what_one_node_saw_counts_although_another_one_gave_no_answer() {
    let some = all_but_one_say(THIRD, vec![on(OTHER, sampled(1, Shown::SlowStorage, 0, 40))]);
    let here = vec![sampled(1, READ, 0, 41), sampled(3, READ, 0, 30), sampled(4, Shown::HeldRow, 0, 20)];
    let waits = judged(here, some);
    assert_eq!(waits[0].waited_for, WaitedFor::Storage { node: OTHER.into(), slow_ms: 40_000 });
    assert!(matches!(waits[1].waited_for, WaitedFor::Unknown { why: NotAsked::OnlySilent, .. }), "{waits:?}");
    assert_eq!(opens(&waits), [slow(OTHER)]);
    let named = waits.iter().map(|wait| wait.silent.iter().map(|one| one.node.as_str()).collect::<Vec<_>>());
    assert_eq!(named.collect::<Vec<_>>(), [vec![THIRD], vec![THIRD], vec![]], "this node explains the last one itself");
}

/// It can hang, have no SQL or just be busy, so nobody says that it's down.
#[test]
fn an_incident_names_the_node_that_gave_no_answer_and_says_only_that() {
    let here = || vec![sampled(1, READ, 0, 41)];
    let known = judged(here(), all_but_one_say(THIRD, vec![on(OTHER, sampled(1, Shown::SlowStorage, 0, 40))]));
    let said = known[0].explanation().render();
    let silent =
        format!("At 2026-11-28T12:04:00Z, node {THIRD} was asked for its samples and gave no answer within 1.0 s.");
    assert!(said.contains(&format!("until node {OTHER} had stored its changes")) && said.ends_with(&silent), "{said}");

    let unknown = judged(here(), all_but_one_say(THIRD, vec![])).remove(0);
    let said = unknown.explanation().render();
    let others = "The other nodes answered, and none of them saw it wait long for its storage or for a row.";
    assert!(said.ends_with(&format!("{others} {silent}")), "{said}");

    let about_itself = SilentNode { within_ms: None, ..unknown.silent[0].clone() };
    let said = LongWait { silent: vec![about_itself], ..unknown }.explanation().render();
    assert!(said.ends_with(&format!("At 2026-11-28T12:04:00Z, node {THIRD} didn't say how busy it is.")), "{said}");
}

#[test]
fn a_saved_row_names_silent_nodes_only_as_a_read_can_have_found_them() {
    let wait = judged(vec![sampled(1, READ, 0, 41)], all_but_one_say(THIRD, vec![])).remove(0);
    let point = wait.counters(FROM, UNTIL).unwrap();
    assert_eq!(point.properties["silent-nodes"], format!("{THIRD} 2026-11-28T12:04:00Z 1000"));
    let at = "2026-11-28T12:04:00Z";
    let many = |count: usize| (1..=count).map(|n| format!("{n:032x} {at} 1000")).collect::<Vec<_>>().join(",");
    for (silent, is_possible) in [
        (format!("{THIRD} {at}"), true),
        (format!("{THIRD} 2026-11-28T11:56:00.000001Z 1000"), true),
        (format!("{OTHER} {at} 1000,{THIRD} {at}"), true),
        (many(MOST_SILENT), true),
        (format!("{THIRD} 2026-11-28T11:56:00Z 1000"), false),
        (format!("{THIRD} 2026-11-28T12:05:01Z 1000"), false),
        (format!("{NODE} {at} 1000"), false),
        (format!("node-3 {at} 1000"), false),
        (format!("{THIRD} {at} 0"), false),
        (format!("{THIRD} {at} 1000 more"), false),
        (format!("{THIRD} {at} soon"), false),
        (THIRD.to_owned(), false),
        (String::new(), false),
        (format!("{THIRD} {at} 1000,{OTHER} {at} 1000"), false),
        (format!("{THIRD} {at} 1000,{THIRD} {at} 1000"), false),
        (many(MOST_SILENT + 1), false),
    ] {
        let mut changed = point.clone();
        changed.properties.insert("silent-nodes".into(), silent.clone());
        let again = replayed(&changed, NODE, UNTIL);
        assert_eq!(again.is_some(), is_possible, "{silent}");
        assert_eq!(again.and_then(|wait| wait.counters(FROM, UNTIL)), is_possible.then_some(changed), "{silent}");
    }
}

fn many(count: usize) -> Vec<String> {
    (1..=count).map(|number| format!("{number:032x}")).collect()
}

/// So whoever reads the incident knows where to look. A cluster can have a thousand nodes, and nobody reads all their names.
#[test]
fn a_wait_that_nobody_explains_names_the_nodes_that_there_was_no_time_to_ask() {
    for (count, expected) in [
        (0, "gave no complete answer in time.".to_owned()),
        (2, format!("There was no time left to ask these nodes: {}.", many(2).join(", "))),
        (20, format!("There was no time left to ask these nodes: {}.", many(20).join(", "))),
        (21, format!("There was no time left to ask 21 nodes, among them {}.", many(20).join(", "))),
    ] {
        let unasked = Unasked::of(&many(count).iter().map(|name| node(name)).collect());
        let others = OtherNodes { unasked, ..OtherNodes::not_asked(NotAsked::NoAnswer) };
        let waits = judged(vec![sampled(1, READ, 0, 41), sampled(2, Shown::SlowStorage, 0, 20)], others);
        let said = waits[0].explanation().render();
        assert!(said.ends_with(&expected), "{said}");
        let point = waits[0].counters(FROM, UNTIL).unwrap();
        assert_eq!(replayed(&point, NODE, UNTIL), Some(waits[0].clone()));
        assert_eq!(waits[1].unasked, Unasked::default(), "this node explains it");
    }
}

#[test]
fn a_saved_row_names_unasked_nodes_only_as_a_read_can_have_left_them_out() {
    let open = judged(vec![sampled(1, READ, 0, 41)], OtherNodes::not_asked(NotAsked::NoAnswer)).remove(0);
    let counters = |wait: &LongWait| wait.counters(FROM, UNTIL).unwrap();
    let beside_a_silent_one = LongWait { silent: all_but_one_say(THIRD, vec![]).silent, ..open.clone() };
    let only_silent = judged(vec![sampled(1, READ, 0, 41)], all_but_one_say(THIRD, vec![])).remove(0);
    let explained = judged(vec![sampled(1, Shown::SlowStorage, 0, 41)], QUIET).remove(0);
    for (wait, unasked, is_possible) in [
        (&open, THIRD.to_owned(), true),
        (&open, format!("{OTHER},{THIRD}"), true),
        (&open, many(MOST_UNASKED).join(","), true),
        (&open, many(MOST_UNASKED).join(",") + " +7", true),
        (&open, format!("{THIRD},{OTHER}"), false),
        (&open, format!("{THIRD},{THIRD}"), false),
        (&open, NODE.to_owned(), false),
        (&open, "node-3".to_owned(), false),
        (&open, String::new(), false),
        (&open, many(MOST_UNASKED + 1).join(","), false),
        (&open, many(MOST_UNASKED - 1).join(",") + " +7", false),
        (&open, many(MOST_UNASKED).join(",") + " +0", false),
        (&open, many(MOST_UNASKED).join(",") + " +some", false),
        (&beside_a_silent_one, OTHER.to_owned(), true),
        (&beside_a_silent_one, THIRD.to_owned(), false),
        (&only_silent, OTHER.to_owned(), false),
        (&explained, OTHER.to_owned(), false),
    ] {
        let mut changed = counters(wait);
        changed.properties.insert("unasked-nodes".into(), unasked.clone());
        let again = replayed(&changed, NODE, UNTIL);
        assert_eq!(again.is_some(), is_possible, "{unasked}");
        assert_eq!(again.and_then(|wait| wait.counters(FROM, UNTIL)), is_possible.then_some(changed), "{unasked}");
    }
}

/// On a healthy server, an INSERT whose function changes one row for each of its own showed this wait for 49 seconds, and
/// nothing between.
#[test]
fn a_session_that_changes_single_rows_opens_nothing_either_whatever_keeps_the_reason_from_us() {
    for why in NotAsked::ALL {
        let waits = judged(vec![sampled(1, WRITE, 0, 49)], OtherNodes::not_asked(why));
        assert_eq!(waits[0].waited_for, WaitedFor::Unknown { why, waited_ms: 49_000, slow_node: None });
        assert_eq!((waits[0].incident(), opens(&waits)), (None, vec![]), "{why:?}");
        let said = waits[0].explanation().render();
        assert!(said.contains("the request just reads or changes a lot of rows"), "{said}");
    }
    assert_eq!(opens(&judged(vec![sampled(1, WRITE, 0, 60)], all_say(vec![]))), [], "nobody saw a wait");
    let beside = vec![sampled(1, WRITE, 0, 60), sampled(2, Shown::SlowStorage, 0, 40)];
    assert_eq!(opens(&judged(beside, QUIET)), [slow(NODE)], "the slow disk explains it");
    let held_rows = judged(vec![sampled(1, WRITE, 0, 40), sampled(1, Shown::HeldRow, 0, 40)], QUIET);
    assert_eq!(opens(&held_rows), [held()]);
    let [Some(wait)] = &held_rows[0].extent().sampled[..] else { panic!("a poll can have seen it") };
    assert_eq!((wait.session.clone(), wait.can_be_unnamed), (Some(format!("{NODE}/4711")), true));
}

#[test]
fn only_requests_of_this_node_without_a_long_call_are_a_question_for_all_nodes() {
    let rows = [
        sampled(1, Shown::SlowStorage, 0, 40),
        sampled(1, FLUSH, 0, 41),
        sampled(3, READ, 0, 60),
        sampled(3, FLUSH, 60, 66),
        sampled(2, Shown::HeldRow, 0, 2),
        sampled(2, WRITE, 0, 30),
        sampled(4, READ, 0, 10),
    ];
    assert_eq!(unexplained(&node(NODE), &rows), [request(3), request(4)]);
}

#[test]
fn a_request_with_both_reasons_has_the_one_that_took_longer() {
    let both = |row_until| vec![sampled(1, Shown::SlowStorage, 0, 20), sampled(1, Shown::HeldRow, 20, row_until)];
    assert!(matches!(judged(both(39), QUIET)[0].waited_for, WaitedFor::Storage { .. }));
    assert!(matches!(judged(both(41), QUIET)[0].waited_for, WaitedFor::Row { waited_ms: 21_000 }));
}

fn replayed(point: &NativeCounterSet, source_node: &str, clock_end: &str) -> Option<LongWait> {
    let target = DatabaseIdentity::server(culprit_yugabyte_portable::ID, "app", "route.invalid", 5433, None).into();
    let source = crate::evidence::ysql_operational_source(source_node);
    let clock = ObservationBounds::new(FROM, clock_end).unwrap();
    LongWait::from_counters(&target, &SourcePartition::Target, &source, clock, point)
}

#[test]
fn a_saved_row_says_the_same_wait_again_and_nothing_that_the_rule_would_not_say() {
    let rows = vec![
        sampled(1, Shown::SlowStorage, 0, 40),
        sampled(1, FLUSH, 0, 41),
        from(OTHER, sampled(2, Shown::SlowStorage, 10, 30)),
        sampled(3, WRITE, 0, 39),
        sampled(3, Shown::HeldRow, 0, 38),
        sampled(4, READ, 0, 20),
        sampled(5, WRITE, 0, 19),
    ];
    for why in NotAsked::ALL {
        let waits = judged(rows.clone(), OtherNodes::not_asked(why));
        assert_eq!(waits.len(), 5);
        for wait in waits {
            let point = wait.counters(FROM, UNTIL).unwrap();
            assert_eq!(replayed(&point, NODE, UNTIL), Some(wait.clone()));
            assert_eq!(replayed(&point, OTHER, UNTIL), None, "another node");
            assert_eq!(replayed(&point, NODE, "2026-11-28T12:04:59Z"), None, "a time after the read");
            assert!(!wait.explanation().render().is_empty());
            for (name, value) in
                [("slow-node", "somewhere"), ("waited-ms", "0"), ("last-sample", "2026-11-28T11:00:00Z"), ("more", "1")]
            {
                let mut other = point.clone();
                other.properties.insert(name.into(), value.into());
                assert_eq!(replayed(&other, NODE, UNTIL), None, "{name}");
            }
        }
    }
    let wait = judged(rows, QUIET).remove(0);
    assert_eq!(wait.counters("2026-11-28T11:59:59Z", UNTIL), None, "a longer time than a read looks back");
}

#[test]
fn a_saved_row_counts_only_for_a_database_of_this_engine() {
    let wait = judged(vec![sampled(1, Shown::SlowStorage, 0, 40)], QUIET).remove(0);
    let point = wait.counters(FROM, UNTIL).unwrap();
    let read_from = |target: CollectionTarget, partition: SourcePartition| {
        let clock = ObservationBounds::new(FROM, UNTIL).unwrap();
        LongWait::from_counters(&target, &partition, &crate::evidence::ysql_operational_source(NODE), clock, &point)
    };
    let database = |engine| DatabaseIdentity::server(engine, "app", "route.invalid", 5433, None).into();
    let ours = || database(culprit_yugabyte_portable::ID);
    assert_eq!(read_from(ours(), SourcePartition::Target), Some(wait));
    assert_eq!(
        read_from(database(culprit_model::EngineId::from_static("another-engine")), SourcePartition::Target),
        None
    );
    let whole_node = CollectionTarget::Shared(crate::statements::node_member(NODE).unwrap());
    assert_eq!(read_from(whole_node, SourcePartition::Target), None);
    let one_process = SourcePartition::InstanceLocal { member: None, epoch: None };
    assert_eq!(read_from(ours(), one_process), None);
}

#[test]
fn a_wait_that_no_node_can_show_has_no_row() {
    let wait = judged(vec![from(OTHER, sampled(1, Shown::SlowStorage, 10, 50))], QUIET).remove(0);
    assert!(wait.counters(FROM, UNTIL).is_some());
    type Change = fn(&mut LongWait);
    let changes: [(&str, Change); 8] = [
        ("a node without an ID", |wait| wait.node = "node-1".into()),
        ("a session on a node without an ID", |wait| wait.session_on = Some("node-1".into())),
        ("a session elsewhere that is here", |wait| wait.session_on = Some(NODE.into())),
        ("no database", |wait| wait.database_oid = 0),
        ("an ID that YugabyteDB keeps for its own work", |wait| wait.query_id = "7".into()),
        ("an ID that no server writes so", |wait| wait.query_id = "-042".into()),
        ("a request without an ID", |wait| wait.request_id = "00000000-0000-0000-0000-000000000000".into()),
        ("a request in capital letters", |wait| wait.request_id = wait.request_id.replace('0', "A")),
    ];
    for (what, change) in changes {
        let mut other = wait.clone();
        change(&mut other);
        assert_eq!(other.counters(FROM, UNTIL), None, "{what}");
    }
}

#[test]
fn a_finding_says_how_long_the_storage_was_slow_and_which_request_it_was() {
    let rows = vec![sampled(1, Shown::SlowStorage, 0, 34), sampled(1, FLUSH, 0, 34)];
    let wait = judged(rows, QUIET).remove(0);
    assert_eq!(
        wait.explanation().render(),
        format!(
            "In 34 of the last 300 seconds, at least one request waited 5 seconds or longer until node {NODE} had stored its \
             changes, or those before them. Request {} of query -42 waited between 2026-11-28T12:00:00Z and \
             2026-11-28T12:00:34Z.",
            request(1)
        )
    );
}

/// Both ends of a rule must name the same events, or a row would never come back.
#[test]
fn what_the_statement_writes_can_be_read() {
    let row = |shown: &str, process| {
        crate::reads::fixture_row(&[
            ("node", Some(NODE)),
            ("request", Some("00000001-1111-2222-3333-444444444444")),
            ("query", Some("-42")),
            ("session_on", Some(NODE)),
            ("shown", Some(shown)),
            ("process", process),
            ("first", Some("2026-11-28T12:00:10Z")),
            ("last", Some("2026-11-28T12:00:50Z")),
        ])
    };
    for (shown, expected) in [("TableRead", READ), ("TableWrite", WRITE), ("StorageFlush", FLUSH)] {
        assert_eq!(Sampled::decode(&row(shown, Some("4711"))).unwrap(), sampled(1, expected, 10, 50));
    }
    for (shown, expected) in [(SHOWS_STORAGE, Shown::SlowStorage), (SHOWS_ROW, Shown::HeldRow)] {
        assert_eq!(Sampled::decode(&row(shown, None)).unwrap(), sampled(1, expected, 10, 50));
    }
    assert!(Sampled::decode(&row("OnCpu_Active", None)).is_err());
}
