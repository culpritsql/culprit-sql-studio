use super::*;
use crate::plan::test_support::{
    deadlocks::{KEY_LOOKUP_XDL, event, whole_graph},
    one_report::{one_report, process_of},
};
use culprit_model::deadlock::DeadlockPattern;

#[test]
fn a_shared_deadlock_takes_the_value_out_of_a_long_statement() {
    // The value begins before the length at which a statement was once cut.
    let sql = format!("SELECT {}shop.dbo.orders.id WHERE a = 'PRIVATE_LITERAL'", " ".repeat(3950));
    assert!(sql.find("PRIVATE").unwrap() < 4000 && sql.len() > 4000);
    for statement in
        [format!("<executionStack><frame>{sql}</frame></executionStack>"), format!("<inputbuf>{sql}</inputbuf>")]
    {
        let xml = format!(r#"<deadlock><process-list><process id="p">{statement}</process></process-list></deadlock>"#);
        let mut graph = parse_deadlock_xml(&xml, "pasted").unwrap().remove(0);
        assert_eq!(graph.processes[0].statement.as_deref(), Some(sql.as_str()));
        redact(&mut graph);
        let rendered = graph.processes[0].statement.as_deref().unwrap();
        assert!(!rendered.contains("PRIVATE_"));
        assert!(rendered.contains("shop.dbo.orders.id"));
        let once = graph.clone();
        redact(&mut graph);
        assert_eq!(graph, once);
    }
}

#[test]
fn a_shared_deadlock_shows_the_names_of_its_objects_and_procedures() {
    let xml = r#"<deadlock>
        <process-list><process id="p">
            <executionStack><frame procname="[sales].[shop].[find.item]">SELECT 1</frame></executionStack>
        </process></process-list>
        <resource-list>
            <keylock objectname="[sales].[shop].[order.lines]"/>
            <keylock objectname="sales..orders"/>
        </resource-list>
    </deadlock>"#;
    let mut graph = parse_deadlock_xml(xml, "pasted").unwrap().remove(0);
    redact(&mut graph);
    assert_eq!(graph.processes[0].procedure.as_deref(), Some("[sales].[shop].[find.item]"));
    assert_eq!(graph.resources[0].object.as_deref(), Some("[sales].[shop].[order.lines]"));
    assert_eq!(graph.resources[1].object.as_deref(), Some("sales..orders"));
}

/// Query Store finds the statement by its hash. A text that isn't the statement's own says so.
#[test]
fn a_deadlock_keeps_the_hash_of_the_statement_that_waited_and_says_if_its_text_is_only_the_batch() {
    let frame = |text: &str| {
        format!(r#"<frame procname="unknown" queryhash="0xef52b103e8b9b8ca" sqlhandle="0x020a">{text}</frame>"#)
    };
    let caller = r#"<frame procname="adhoc" queryhash="0x01">EXECUTE dbo.close_days</frame>"#;
    let sent = "<inputbuf>SET NOCOUNT ON; UPDATE dbo.stock_days SET open = 0</inputbuf>";
    for (stack, text, is_only_batch) in [
        (frame("UPDATE dbo.stock_days SET open = 0"), "UPDATE dbo.stock_days SET open = 0", false),
        (frame("\nunknown    "), "SET NOCOUNT ON; UPDATE dbo.stock_days SET open = 0", true),
        (frame("unknown") + caller, "EXECUTE dbo.close_days", true),
    ] {
        let process = format!(r#"<process id="p"><executionStack>{stack}</executionStack>{sent}</process>"#);
        let xml = format!("<deadlock><process-list>{process}</process-list></deadlock>");
        let graph = parse_deadlock_xml(&xml, "pasted").unwrap().remove(0);
        let [process] = graph.processes.as_slice() else { panic!("{graph:?}") };
        let hash = process.query_hash.unwrap().to_string();
        assert_eq!(hash, "EF52B103E8B9B8CA", "as Query Store writes it");
        assert_eq!((process.statement.as_deref(), process.is_only_batch), (Some(text), is_only_batch), "{stack}");
    }
    // Zeros are how the server says that it knows none. A pasted graph can have anything there.
    for unknown in ["0x0000000000000000", "0xef52", "hash;Pwd=SECRET1"] {
        let xml = format!(
            r#"<deadlock><process-list><process id="p"><executionStack>
            <frame queryhash="{unknown}">unknown</frame></executionStack></process></process-list></deadlock>"#
        );
        let graph = parse_deadlock_xml(&xml, "pasted").unwrap().remove(0);
        assert_eq!((graph.processes[0].query_hash, graph.processes[0].is_only_batch), (None, false), "{unknown}");
    }
}

/// A graph prints names without their quotes.
#[test]
fn a_deadlock_names_a_table_that_sql_would_have_to_quote() {
    for table in ["sales-eu.dbo.orders", "sales.dbo.Order Details", "bw.sap./BIC/FSALES"] {
        let mut found = parse_deadlock_xml(&KEY_LOOKUP_XDL.replace("shop.shop.customers", table), "pasted").unwrap();
        let graph = &mut found[0];
        assert_eq!((graph.pattern, &graph.objects[..]), (DeadlockPattern::KeyLookup, &[table.to_owned()][..]));
        redact(graph);
        assert_eq!(graph.objects, [table]);
    }
    let sql = KEY_LOOKUP_XDL.replace("shop.shop.customers", "orders WHERE id = 7");
    assert!(parse_deadlock_xml(&sql, "pasted").unwrap()[0].objects.is_empty());
}

#[test]
fn a_saved_xdl_is_parsed_and_explained() {
    let found = parse_deadlock_xml(KEY_LOOKUP_XDL, "pasted").unwrap();
    assert_eq!(found.len(), 1);
    let d = &found[0];
    assert_eq!(d.pattern, DeadlockPattern::KeyLookup);
    assert!(d.at.is_none(), "an imported graph without an event clock stays undated");
    assert_eq!(d.objects, vec!["shop.shop.customers".to_string()]);
    let victim = d.victim().unwrap();
    assert_eq!((victim.session.as_deref(), victim.application.as_deref()), (Some("61"), Some("orders-api")));
    assert_eq!(victim.isolation.as_deref(), Some("read committed"));
    assert!(victim.statement.as_deref().unwrap().starts_with("SELECT id, name"));
    assert_eq!(d.resources[0].holders[0].mode.as_deref(), Some("X"));
}

#[test]
fn system_health_events_carry_their_time_and_dtds_are_refused() {
    let found = parse_deadlock_xml(&event("2026-10-11T12:05:01.123Z"), "system_health").unwrap();
    assert_eq!(found[0].at.as_deref(), Some("2026-10-11T12:05:01.123000000Z"));
    let evil = r#"<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><deadlock>&e;</deadlock>"#;
    assert!(parse_deadlock_xml(evil, "pasted").is_err());
    assert!(parse_deadlock_xml("<nothing/>", "pasted").is_err());
}

#[test]
fn full_event_precision_distinguishes_repeated_participants_and_canonicalizes_replays() {
    let first = parse_deadlock_xml(&event("2026-10-11T12:05:01.1234567Z"), "system_health").unwrap();
    let second = parse_deadlock_xml(&event("2026-10-11T12:05:01.1234568Z"), "system_health").unwrap();
    let replay = parse_deadlock_xml(&event("2026-10-11T14:05:01.123456700+02:00"), "system_health").unwrap();
    assert_eq!(first[0].at.as_deref(), Some("2026-10-11T12:05:01.123456700Z"));
    assert_eq!(second[0].at.as_deref(), Some("2026-10-11T12:05:01.123456800Z"));
    assert_ne!(first[0].id, second[0].id, "two native events with the same SPIDs remain distinct");
    assert_eq!(first, replay, "equivalent explicit offsets and trailing zeros describe the same event");
    assert_eq!(first[0].processes, second[0].processes);
    assert_eq!(first[0].headline, second[0].headline);
    assert_eq!(first[0].explanation, second[0].explanation);
    assert_eq!(first[0].fixes, second[0].fixes);
}

#[test]
fn invalid_event_clocks_are_rejected_without_inventing_an_offset_or_losing_precision() {
    let too_long = format!("2026-10-11T12:05:01.{}Z", "0".repeat(50));
    for at in [
        "",
        "2026-10-11T12:05:01.1234567",
        "2026-10-11T12:05:01.1234567Zgarbage",
        "2026-02-30T12:05:01.1234567Z",
        "2026-10-11T12:05:01.1234567001Z",
        too_long.as_str(),
    ] {
        let xml = event(at);
        assert!(parse_deadlock_xml(&xml, "pasted").is_err(), "invalid event clock: {at}");
        assert!(
            parse_with_time(&xml, "system_health", Some("2026-10-11T12:05:01.1234567Z")).is_err(),
            "a native row clock cannot repair an invalid event clock: {at}"
        );
    }
}

#[test]
fn a_claimed_report_cannot_be_empty_or_borrow_a_nested_events_graph() {
    for name in ["xml_deadlock_report", "database_xml_deadlock_report"] {
        for at in ["bad-clock", "2026-10-11T12:05:01.1234567Z"] {
            let missing =
                format!(r#"<event name="{name}" timestamp="{at}"><data name="xml_report"><value/></data></event>"#);
            assert!(parse_deadlock_xml(&missing, "pasted").is_err());
            assert!(parse_with_time(&missing, "system_health", Some("2026-10-11T12:05:01.1234567Z")).is_err());
            let nested =
                format!(r#"<event name="{name}" timestamp="{at}">{}</event>"#, event("2026-10-11T12:05:01.1234567Z"));
            assert!(parse_deadlock_xml(&nested, "pasted").is_err());
        }
    }
    assert!(parse_deadlock_xml(r#"<event name="unrelated"/>"#, "system_health").unwrap().is_empty());
}

#[test]
fn a_native_row_clock_qualifies_identity_before_construction_and_must_agree_with_event_time() {
    let at = "2026-10-11T12:05:01.1234567Z";
    let supplied = parse_with_time(KEY_LOOKUP_XDL, "system_health", Some(at)).unwrap();
    let wrapped = parse_deadlock_xml(&event(at), "system_health").unwrap();
    assert_eq!(supplied, wrapped, "a timestamp-less native graph and its ring replay share one identity");
    let later = parse_with_time(KEY_LOOKUP_XDL, "system_health", Some("2026-10-11T12:05:01.1234568Z")).unwrap();
    assert_ne!(supplied[0].id, later[0].id, "the native fallback clock is not assigned after ID construction");
    assert!(parse_with_time(&event(at), "system_health", Some("2026-10-11T12:05:01.1234568Z")).is_err());
    assert!(parse_with_time(&event(at), "system_health", Some("2026-10-11T12:05:01.1234567")).is_err());
}

#[test]
fn a_claimed_deadlock_requires_a_graph_while_unrelated_events_can_be_empty() {
    for xml in ["<RingBufferTarget/>", r#"<RingBufferTarget><event name="wait_info"/></RingBufferTarget>"#] {
        assert!(parse_deadlock_xml(xml, "system_health").unwrap().is_empty());
    }
    let malformed = r#"<event name="xml_deadlock_report" timestamp="2026-10-11T12:05:01.1234568Z"><data name="xml_report"><value><deadlock/></value></data></event>"#;
    assert!(parse_deadlock_xml(malformed, "system_health").is_err());
    let partial = format!("<RingBufferTarget>{}{malformed}</RingBufferTarget>", event("2026-10-11T12:05:01.1234567Z"));
    assert!(
        parse_deadlock_xml(&partial, "system_health").is_err(),
        "a malformed claimed graph cannot yield a successful partial set"
    );
}

fn id(xml: &str) -> String {
    let [graph] = <[_; 1]>::try_from(parse_deadlock_xml(xml, "pasted").unwrap()).unwrap();
    graph.id
}

/// Management Studio saves the graph without its event, so the event's time can't be part of the ID.
#[test]
fn a_saved_graph_has_the_id_of_its_event() {
    let graph = whole_graph("8194443284a0");
    let saved = id(&graph);
    assert_eq!(id(&format!("<deadlock-list>{graph}</deadlock-list>")), saved);
    for (name, at) in [
        ("xml_deadlock_report", "2026-10-11T12:05:01.123Z"),
        ("database_xml_deadlock_report", "2026-10-11T12:05:01.1234567Z"),
    ] {
        let event = format!(r#"<event name="{name}" timestamp="{at}"><data><value>{graph}</value></data></event>"#);
        assert_eq!(id(&event), saved, "{name}");
    }
    let mut shared = parse_deadlock_xml(&graph, "pasted").unwrap().remove(0);
    redact(&mut shared);
    assert_eq!(shared.id, saved);
}

/// Everybody may see the ID, so nobody can try values on it.
#[test]
fn deadlocks_that_only_a_value_tells_apart_have_one_id() {
    assert_eq!(id(&whole_graph("8194443284a0")), id(&whole_graph("61a06abd401c")));
}

#[test]
fn another_deadlock_of_the_same_sessions_has_its_own_id() {
    let graph = whole_graph("8194443284a0");
    let original = id(&graph);
    for (was, is) in [
        (r#"xactid="6615""#, r#"xactid="6616""#),
        (r#"lasttranstarted="2026-10-11T12:04:58.070""#, r#"lasttranstarted="2026-10-11T12:04:58.073""#),
        (r#"waittime="1891""#, r#"waittime="1892""#),
        (r#"<victimProcess id="process6007a5c28"/>"#, r#"<victimProcess id="process6007a4478"/>"#),
        (r#"id="lock60a4f5b80""#, r#"id="lock60a4f5b81""#),
    ] {
        assert!(graph.contains(was), "{was}");
        assert_ne!(id(&graph.replace(was, is)), original, "{was}");
    }
}

/// Whoever saved a deadlock finds it again by this ID, so a change here loses it.
#[test]
fn a_report_with_one_deadlock_keeps_the_id_that_it_always_had() {
    assert_eq!(id(&whole_graph("8194443284a0")), "ef361abdcba10dab02b8f3d306f7e58f0849e9474ca5fb9e3cd473de8898a541");
}

/// What somebody sees who pastes it.
fn deadlocks(xml: &str) -> Vec<Deadlock> {
    parse_pasted(xml, None).unwrap()
}

const WITHOUT_A_LOCK: &str = "holds none of these locks and waits for none of them";

fn sessions(deadlock: &Deadlock) -> Vec<&str> {
    deadlock.processes.iter().filter_map(|process| process.session.as_deref()).collect()
}

/// A report once counted as one deadlock, with all sessions and victims in it.
#[test]
fn each_deadlock_of_a_report_stands_for_itself() {
    let report = one_report(0..10);
    let all = deadlocks(&report);
    assert_eq!(all.len(), 10);
    for (nth, deadlock) in all.iter().enumerate() {
        // It's the same as in a report of its own.
        let [alone] = <[_; 1]>::try_from(deadlocks(&one_report(nth..nth + 1))).unwrap();
        let mut with_its_id = deadlock.clone();
        with_its_id.id.clone_from(&alone.id);
        assert_eq!(with_its_id, alone, "{nth}");
        assert_eq!(sessions(deadlock), [(100 + 2 * nth).to_string(), (101 + 2 * nth).to_string()]);
        assert_eq!(deadlock.processes.iter().map(|process| process.victim).collect::<Vec<_>>(), [true, false]);
        assert_eq!(deadlock.resources.len(), 2);
        assert_eq!(deadlock.pattern, DeadlockPattern::OppositeOrder);
        assert!(!deadlock.explanation.contains(WITHOUT_A_LOCK));
    }
    let event = format!(
        r#"<event name="xml_deadlock_report" timestamp="2026-10-11T12:05:01.123Z"><data><value>{report}</value></data></event>"#
    );
    let ids = |all: &[Deadlock]| all.iter().map(|deadlock| deadlock.id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&deadlocks(&event)), ids(&all));
    assert_eq!(ids(&all).into_iter().collect::<BTreeSet<_>>().len(), 10);
}

fn with(report: &str, changes: &[(&str, &str)]) -> Vec<Deadlock> {
    let changed = changes.iter().fold(report.to_owned(), |report, (was, is)| {
        assert!(report.contains(was), "{was}");
        report.replace(was, is)
    });
    deadlocks(&changed)
}

/// What holds two pairs of sessions together makes one deadlock of them, also if SQL Server ended two of its sessions.
#[test]
fn sessions_that_hang_together_stay_in_one_deadlock() {
    let report = one_report(0..3);
    let waits_for_the_first = format!(r#"<waiter id="{}""#, process_of(100));
    let both_wait = format!(r#"<waiter id="{}" mode="X" requestType="wait"/>{waits_for_the_first}"#, process_of(102));
    let together: [(&str, (&str, &str)); 2] = [
        ("two threads of one session", (r#"spid="102""#, r#"spid="101""#)),
        ("a session that waits for what both have", (&waits_for_the_first, &both_wait)),
    ];
    for (name, change) in together {
        let all = with(&report, &[change]);
        let victims = |deadlock: &Deadlock| deadlock.processes.iter().filter(|process| process.victim).count();
        assert_eq!(all.iter().map(victims).collect::<Vec<_>>(), [2, 1], "{name}");
        assert_eq!(all.iter().map(|it| (it.processes.len(), it.resources.len())).collect::<Vec<_>>(), [(4, 4), (2, 2)]);
    }
    // Two locks can have one name. A saved report no longer has these names, and it has to give the same deadlocks.
    let one_name = (r#"id="lock_items_1""#, r#"id="lock_items_0""#);
    assert_eq!(with(&report, &[one_name]).len(), 3);
}

/// Nobody can say where such a session belongs. It stays in the list, and the explanation says so.
#[test]
fn a_session_without_a_lock_stays_and_the_explanation_says_so() {
    // The report doesn't have the locks of the sessions 102 and 103.
    let report = one_report(0..2);
    let own = |table: &str| {
        let from = report.find(&format!(r#"id="lock_{table}_1""#)).unwrap();
        let start = report[..from].rfind("<keylock").unwrap();
        let end = from + report[from..].find("</keylock>").unwrap() + "</keylock>".len();
        &report[start..end]
    };
    let all = with(&report, &[(own("orders"), ""), (own("items"), "")]);
    assert_eq!(all.len(), 1);
    assert_eq!(sessions(&all[0]), ["100", "102", "101", "103"]);
    assert_eq!(all[0].resources.len(), 2);
    assert!(all[0].explanation.contains(WITHOUT_A_LOCK), "{}", all[0].explanation);
    // A thread of a parallel query needs no lock if another thread of its session has one.
    let threads = [(r#"spid="102""#, r#"spid="100""#), (r#"spid="103""#, r#"spid="101""#)];
    let all = with(&report, &[&[(own("orders"), ""), (own("items"), "")], &threads[..]].concat());
    assert_eq!((all.len(), all[0].processes.len(), all[0].resources.len()), (1, 4, 2));
    assert!(!all[0].explanation.contains(WITHOUT_A_LOCK), "{}", all[0].explanation);
    // Without any lock nobody can tell two deadlocks apart, so the report is one, as it always was.
    let none = with(&report, &[(&report[report.find("<resource-list>").unwrap()..], "</deadlock>")]);
    assert_eq!((none.len(), none[0].processes.len()), (1, 4));
}

/// SQL Server names a holder or a waiter now and then that it doesn't describe.
#[test]
fn a_lock_whose_session_the_report_doesnt_describe_vanishes_from_no_deadlock() {
    let report = one_report(0..2);
    let all = with(&report, &[(&format!(r#"<owner id="{}""#, process_of(102)), r#"<owner id="process0""#)]);
    assert_eq!(all.iter().map(|deadlock| deadlock.resources.len()).collect::<Vec<_>>(), [2, 2]);
}

/// Somebody can paste a file of any kind. The time for it may only grow with its length.
#[test]
fn a_report_with_very_many_sessions_takes_no_longer_than_its_length_asks_for() {
    let sessions: String = (0..60_000).map(|nth| format!(r#"<process id="p{nth}" spid="{nth}"/>"#)).collect();
    let victims: String = (0..30_000).map(|nth| format!(r#"<victimProcess id="p{}"/>"#, 2 * nth)).collect();
    let locks: String = (0..30_000)
        .map(|nth| {
            let (one, other) = (2 * nth, 2 * nth + 1);
            format!(r#"<keylock id="l{nth}"><owner-list><owner id="p{one}"/></owner-list><waiter-list><waiter id="p{other}"/></waiter-list></keylock>"#)
        })
        .collect();
    let report = format!(
        "<deadlock><victim-list>{victims}</victim-list><process-list>{sessions}</process-list><resource-list>{locks}</resource-list></deadlock>"
    );
    let began = std::time::Instant::now();
    let all = deadlocks(&report);
    assert_eq!(all.len(), 30_000);
    assert!(began.elapsed().as_secs() < 30, "{:?}", began.elapsed());
}

/// Reports that SQL Server wrote for deadlocks that somebody made on purpose. Only whole frames of the stacks are left out.
mod reports {
    use super::*;

    const TEN_PAIRS: &str = include_str!("../test_support/reports/ten_pairs_on_2022.xml");
    const FIVE_PAIRS: &str = include_str!("../test_support/reports/five_pairs_on_2025.xml");
    const TWO_RINGS: [&str; 2] = [
        include_str!("../test_support/reports/two_rings_of_three_on_2022.xml"),
        include_str!("../test_support/reports/two_rings_of_three_on_2025.xml"),
    ];
    const ONE_PAIR: &str = include_str!("../test_support/reports/one_pair_first.xml");

    /// How many processes, victims and locks each deadlock has.
    fn sizes(xml: &str) -> Vec<(usize, usize, usize)> {
        let victims = |deadlock: &Deadlock| deadlock.processes.iter().filter(|process| process.victim).count();
        let all = deadlocks(xml);
        all.iter().map(|it| (it.processes.len(), victims(it), it.resources.len())).collect()
    }

    #[test]
    fn each_deadlock_of_the_server_is_told_apart() {
        assert_eq!(sizes(TEN_PAIRS), [(2, 1, 2); 10]);
        assert_eq!(sizes(FIVE_PAIRS), [(2, 1, 2); 5]);
        for rings in TWO_RINGS {
            assert_eq!(sizes(rings), [(3, 1, 3); 2]);
        }
    }

    #[test]
    fn a_report_with_one_deadlock_stays_as_the_server_wrote_it() {
        let report = parse_deadlock_xml(ONE_PAIR, "pasted").unwrap();
        assert_eq!(report.len(), 1);
        assert_eq!(deadlocks(ONE_PAIR), report);
    }

    /// A copy without values has other names for the locks.
    #[test]
    fn a_shared_copy_has_the_same_deadlocks() {
        for xml in [TEN_PAIRS, FIVE_PAIRS, TWO_RINGS[0], TWO_RINGS[1], ONE_PAIR] {
            let seen = |all: Vec<Deadlock>| {
                let ids = |of: &Deadlock| of.processes.iter().map(|process| process.id.clone()).collect::<Vec<_>>();
                all.into_iter().map(|it| (ids(&it), it.id)).collect::<Vec<_>>()
            };
            let mut report = parse_deadlock_xml(xml, "pasted").unwrap().remove(0);
            let live = seen(separate(report.clone()));
            redact(&mut report);
            assert_eq!(seen(separate(report)), live);
        }
    }
}
