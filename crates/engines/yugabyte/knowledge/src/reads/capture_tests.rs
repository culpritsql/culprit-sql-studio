//! Exercise native declarations with bounded evidence before any transport or Core union conversion.
use super::{
    ScanDriver, Target, activity,
    approval::Approval,
    capture_plans,
    fixture::{
        BACKEND, NODE, NOW, OTHER_NODE, REQUEST, Reader, identified, instrumented, probe as server_row, row, survey,
    },
    fixture_owner,
    history::StoredPlan,
    lists::{indexes::Indexes, retained_plans::RetainedPlans, settings::Settings, tables::Tables},
    operational::OperationalCapture,
    paged::{EarlierStatements, PageCapture},
    probe,
    progress::Request,
    statements::{StatementCounters, StatementDefinitions},
    trust,
    waits::WaitWindow,
};
use crate::{
    paged_capture::{PageRead, PageRow, tests::Capture},
    plan_capture::decode_stored,
    probe::MAX_FANOUT_NODES,
    statements::known_columns,
};
use culprit_model::{
    Capability, Error, ErrorCode, Result,
    coverage::{OtherMember, OtherMembers, SourcePart, UnreadAnswer, WhyPartial},
    time::canonical_time,
    waits::WaitClass,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionTarget, SnapshotScope, SourcePartition,
    query_definitions::seen::{SeenStatement, SeenStatements},
    text_query::{ArrayParameter, NoticeRead, Row},
};
use std::{
    cell::Cell,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const STARTED: &str = "2020-01-01T05:00:00Z";
const HOST: &str = "fixture.invalid";
const PORT: u16 = 5433;

fn scripted(replies: Vec<Result<Vec<Row>>>) -> Reader {
    Reader { replies: replies.into(), ..Default::default() }
}

fn local_probe() -> Vec<Result<Vec<Row>>> {
    vec![Ok(vec![server_row(&[("started", Some(STARTED))])]), Ok(vec![row(&[("node", Some(NODE))])])]
}

#[tokio::test]
async fn page_header_and_settings_request_share_the_owner_budget_and_native_source() {
    let owner = fixture_owner();
    let budget = CollectionBudget { max_snapshot_rows: 10, page_rows: 5, ..Default::default() };
    let mut capture = PageCapture::new(HOST.into(), PORT, owner, PageRead::of::<Settings>(), budget);
    let mut replies = identified(Some(NODE), STARTED);
    replies.extend(identified(Some(OTHER_NODE), STARTED));
    let mut reader = scripted(replies);
    assert!(capture.request().is_err());
    assert!(capture.decode(&[], true).is_err());
    assert!(capture.recheck(&mut reader, Approval::default()).await.is_err());
    assert!(reader.calls.is_empty());
    let header = capture.describe(&mut reader, Approval::default()).await.unwrap();
    assert_eq!(header.node, NODE);
    assert_eq!(header.owner.id(), owner.id());
    assert!(capture.describe(&mut reader, Approval::default()).await.is_err());
    assert_eq!(reader.calls.len(), 1);
    let query = capture.request().unwrap();
    assert_eq!(query.limit, 11);
    assert!(query.sql.contains("$1"));
    let Some(ArrayParameter::Text(names)) = query.parameter else { panic!("expected a separate settings name array") };
    assert_eq!(names, crate::settings::READ.names().collect::<Vec<_>>());
    assert!(capture.decode(&[], true).unwrap().is_empty());
    reader.notices += 1;
    let check = capture.recheck(&mut reader, Approval::default()).await.unwrap();
    assert!(!check.unchanged);
    let why = Some(SourcePart::Because(WhyPartial::LeftOut));
    assert!(
        matches!(check.scopes.as_slice(), [SnapshotScope::Available { part, .. }] if *part == why),
        "the server warned"
    );
    assert!(reader.replies.is_empty());
}

#[tokio::test]
async fn a_list_of_tables_says_which_node_it_asked_and_belongs_to_the_whole_database() {
    for (list, counts_for_itself) in [(PageRead::of::<Tables>(), false), (PageRead::of::<Indexes>(), true)] {
        let budget = CollectionBudget::default();
        let mut capture = PageCapture::new(HOST.into(), PORT, fixture_owner(), list, budget);
        let mut replies = identified(Some(NODE), STARTED);
        replies.extend(counts_for_itself.then(|| Ok(vec![member(NODE, "here")])));
        replies.extend(identified(Some(NODE), STARTED));
        let mut reader = scripted(replies);
        let header = capture.describe(&mut reader, Approval::default()).await.unwrap();
        assert!(header.execution().unwrap().names_its_server(false));
        assert_eq!(header.partition(), &SourcePartition::Target);
        let check = capture.recheck(&mut reader, Approval::default()).await.unwrap();
        assert_eq!(check.execution.map(|node| node.partition), header.execution().map(|node| node.partition.clone()));
    }
}

/// Only a read of the statements depends on the extension that counts them.
#[tokio::test]
async fn a_read_is_dropped_if_its_login_or_its_extension_changed_meanwhile() {
    let before = [("started", Some(STARTED)), ("node", Some(NODE)), ("backend", Some("777"))];
    let before = [&before[..], &[("all_stats", Some("t")), ("statement_schema", Some("public"))]].concat();
    for (about_statements, changed, unchanged) in [
        (false, None, true),
        (false, Some(("all_stats", Some("f"))), false),
        (true, None, true),
        (true, Some(("all_stats", Some("f"))), false),
        (true, Some(("statement_schema", Some("moved"))), false),
        (true, Some(("statement_schema", None)), false),
    ] {
        let read = if about_statements { PageRead::of::<StatementCounters>() } else { PageRead::of::<Tables>() };
        let answers = |change: Option<(&'static str, Option<&'static str>)>| {
            let fields: Vec<_> =
                before.iter().copied().filter(|(name, _)| change.is_none_or(|it| it.0 != *name)).collect();
            let server = server_row(&[&fields[..], change.as_slice()].concat());
            vec![Ok(vec![server]); if about_statements { 2 } else { 1 }]
        };
        let mut replies = answers(None);
        if about_statements {
            replies.push(Ok(vec![row(&[("trusted", Some("t"))])]));
            replies.push(Ok(known_columns().iter().map(|name| row(&[("attname", Some(name))])).collect()));
            replies.push(Ok(vec![survey("2")]));
        }
        replies.extend(answers(changed));
        let mut reader = scripted(replies);
        let mut capture = PageCapture::new(HOST.into(), PORT, fixture_owner(), read, CollectionBudget::default());
        capture.describe(&mut reader, Approval::default()).await.unwrap();
        let check = capture.recheck(&mut reader, Approval::default()).await.unwrap();
        assert_eq!(check.unchanged, unchanged, "{changed:?}");
        assert!(reader.replies.is_empty(), "{changed:?}");
    }
}

/// An older release doesn't always show it. The tables are the same on every node, and what a node counts is not.
#[tokio::test]
async fn a_node_without_a_name_still_lists_the_tables_and_says_why_it_counts_nothing() {
    let nameless = || {
        let answers = [None, Some(NODE)].map(|node| identified(node, STARTED));
        scripted(answers.into_iter().flatten().collect())
    };
    let of = |read| PageCapture::new(HOST.into(), PORT, fixture_owner(), read, CollectionBudget::default());
    let mut reader = nameless();
    let mut tables = of(PageRead::of::<Tables>());
    assert!(tables.describe(&mut reader, Approval::default()).await.unwrap().execution().is_none());
    assert!(tables.recheck(&mut reader, Approval::default()).await.unwrap().unchanged, "it has shown its name by now");
    for read in [PageRead::of::<StatementCounters>(), PageRead::of::<RetainedPlans>(), PageRead::of::<Indexes>()] {
        let refused = of(read).describe(&mut nameless(), Approval::default()).await.err().unwrap();
        assert_eq!(refused.diagnostic().unwrap().refusal, Some(crate::own_node::hidden()), "{}", read.source());
    }
}

/// Releases before 2026.1 start without them, and an empty list alone would say that no statement had a plan.
#[tokio::test]
async fn a_server_that_keeps_no_plans_is_named_as_the_reason_for_an_empty_list() {
    let refusal = crate::reads::history::not_kept();
    for (track, kept) in [("none", false), ("all", true)] {
        let mut capture = PageCapture::new(
            HOST.into(),
            PORT,
            fixture_owner(),
            PageRead::of::<RetainedPlans>(),
            CollectionBudget::default(),
        );
        let mut replies = identified(Some(NODE), STARTED);
        replies.extend(identified(Some(NODE), STARTED));
        replies.push(Ok(vec![row(&[("track", Some(track))])]));
        let mut reader = scripted(replies);
        capture.describe(&mut reader, Approval::default()).await.unwrap();
        capture.decode(&[], true).unwrap();
        let ended = capture.recheck(&mut reader, Approval::default()).await.map(drop);
        assert_eq!(ended.is_ok(), kept, "{track}");
        let said = ended.err().and_then(|error| error.diagnostic().unwrap().refusal.clone());
        assert_eq!(said, (!kept).then(|| refusal.clone()), "{track}");
    }
    let switch_on = "ALTER ROLE ALL SET yb_pg_stat_plans_track='all';";
    assert!(refusal.message().render().contains(switch_on));
    let seed = include_str!("../../../../../../dev/yugabyte/seed.sql");
    assert!(seed.lines().any(|line| line == switch_on), "the live tests run the advice as it is");
}

fn member(node: &str, host: &str) -> Row {
    row(&[("node", Some(node)), ("host", Some(host))])
}

/// Each node counts for itself how often it read an index, so a list says whose counts are missing.
#[tokio::test]
async fn a_list_of_indexes_names_the_nodes_that_count_for_themselves() {
    let read = |answer: Result<Vec<Row>>| async move {
        let list = PageRead::of::<Indexes>();
        let mut capture = PageCapture::new(HOST.into(), PORT, fixture_owner(), list, CollectionBudget::default());
        let mut replies = identified(Some(NODE), STARTED);
        replies.push(answer);
        replies.extend(identified(Some(NODE), STARTED));
        let mut reader = scripted(replies);
        capture.describe(&mut reader, Approval::default()).await?;
        let check = capture.recheck(&mut reader, Approval::default()).await?;
        let [SnapshotScope::Available { other_members, .. }] = check.scopes.as_slice() else { panic!("one source") };
        Ok::<_, Error>(other_members.clone().unwrap())
    };
    let other = OtherMember { name: "second".into(), source: format!("ysql-pg_index-{OTHER_NODE}") };
    let both = read(Ok(vec![member(NODE, "first"), member(OTHER_NODE, "second")])).await.unwrap();
    assert_eq!(both, OtherMembers { listed: vec![other.clone()], all_listed: true });
    let alone = read(Ok(vec![member(NODE, "first")])).await.unwrap();
    assert_eq!(alone, OtherMembers { listed: vec![], all_listed: true });
    let without_itself = read(Ok(vec![member(OTHER_NODE, "second")])).await.unwrap();
    assert_eq!(without_itself, OtherMembers { listed: vec![other], all_listed: false });
    let crowd: Vec<_> = (0..=MAX_FANOUT_NODES).map(|nth| member(&format!("{nth:032x}"), "one of many")).collect();
    assert!(!read(Ok(crowd)).await.unwrap().all_listed);
    let refused = Error::new(ErrorCode::PermissionDenied, "refused".to_owned());
    assert_eq!(read(Err(refused)).await.unwrap(), OtherMembers { listed: vec![], all_listed: false });
    assert!(read(Err(CollectionStop::QueryLimit.error())).await.is_err());
}

fn statement(id: &str, at: &str, calls: &str, more: &[(&str, Option<&str>)]) -> Row {
    let mut fields = vec![
        ("queryid", Some(id)),
        ("dbid", Some("42")),
        ("userid", Some("10")),
        ("toplevel", Some("true")),
        ("observed_at", Some(at)),
        ("calls", Some(calls)),
        ("rows", Some("3")),
        ("total_exec_time", Some("0.5")),
        ("docdb_rows_scanned", Some("9")),
        ("docdb_rows_returned", Some("3")),
        ("total_retries", Some("0")),
        ("conflict_retries", Some("0")),
        ("read_restart_retries", Some("0")),
        ("temp_blks_read", Some("0")),
        ("temp_blks_written", Some("0")),
        ("temp_blk_read_time", Some("0")),
        ("temp_blk_write_time", Some("0")),
        ("temp_block_bytes", Some("8192")),
    ];
    fields.extend(more);
    row(&fields)
}

/// What a node says to a read of its two statements. Only the second one runs.
#[derive(Clone, Copy)]
struct Told<'a> {
    node: &'a str,
    started: &'a str,
    /// The process that answers the first question, and the one that answers the last.
    backends: [&'a str; 2],
    /// When it last set its counters to zero. An older node doesn't say it.
    reset: Option<&'a str>,
    without: &'a str,
    at: &'a str,
    calls: &'a str,
    notices: u64,
    /// The read has room for one statement, and the second one came after the node was asked how many it has.
    full: bool,
}

const TOLD: Told<'static> = Told {
    node: NODE,
    started: STARTED,
    backends: ["777"; 2],
    reset: Some("2020-01-01T05:10:00Z"),
    without: "",
    at: "2020-01-01T06:00:00Z",
    calls: "7",
    notices: 0,
    full: false,
};

/// How many statements the read lists, the earlier read that it names, and what it leaves for the next one.
async fn counted(
    told: Told<'_>,
    earlier: Option<&Arc<EarlierStatements>>,
) -> (usize, Option<String>, Option<Arc<EarlierStatements>>) {
    let server = |backend| {
        let info = Some(if told.reset.is_some() { "t" } else { "f" });
        let who = [("started", Some(told.started)), ("node", Some(told.node)), ("backend", Some(backend))];
        let instruments = [("statement_schema", Some("public")), ("statement_info", info)];
        [server_row(&who), server_row(&instruments)].map(|answer| Ok(vec![answer]))
    };
    let mut replies = Vec::from(server(told.backends[0]));
    replies.push(Ok(vec![row(&[("trusted", Some("t"))])]));
    let columns = known_columns();
    let columns = columns.iter().filter(|name| *name != told.without);
    replies.push(Ok(columns.map(|name| row(&[("attname", Some(name))])).collect()));
    replies.push(Ok(vec![survey(if told.full { "1" } else { "2" })]));
    replies.extend(server(told.backends[1]));
    let mut reader = scripted(replies);
    let budget = match told.full {
        true => CollectionBudget { page_rows: 1, max_snapshot_rows: 3, ..Default::default() },
        false => CollectionBudget::default(),
    };
    let mut capture = PageCapture::new(HOST.into(), PORT, fixture_owner(), PageRead::of::<StatementCounters>(), budget)
        .after(earlier.cloned());
    let header = capture.describe(&mut reader, Approval::default()).await.unwrap();
    assert!(header.execution().unwrap().names_its_server(false), "a node, and every node writes");
    assert_eq!(capture.request().unwrap().sql.contains("pg_stat_statements_info"), told.reset.is_some());
    let epoch = [("all_reset", told.reset), ("removals", Some("3"))];
    let epoch = if told.reset.is_some() { &epoch[..] } else { &[] };
    let rows = [statement("7", told.at, "41", epoch), statement("8", told.at, told.calls, epoch)];
    let (mut listed, mut since) = (0, None);
    for record in capture.decode(&rows, true).unwrap() {
        match record {
            PageRow::StatementCounters(block) => listed += block.samples.len(),
            PageRow::StatementPopulation(all) => {
                since = all.since.map(|since| canonical_time(since.observed_at.as_str()).unwrap())
            }
            _ => panic!("only counters"),
        }
    }
    assert!(capture.remembered().is_none(), "the read hasn't checked its node again");
    reader.notices = told.notices;
    let check = capture.recheck(&mut reader, Approval::default()).await.unwrap();
    assert!(reader.replies.is_empty());
    let answered = check.execution.map(|execution| execution.partition);
    assert_eq!(answered.as_ref(), check.unchanged.then_some(header.partition()), "the same node at the end");
    (listed, since, capture.remembered())
}

#[tokio::test]
async fn a_read_of_a_node_lists_what_has_run_since_the_last_complete_one_of_the_same_node() {
    let (listed, since, first) = counted(TOLD, None).await;
    assert_eq!((listed, since), (2, None));
    let first = first.unwrap();
    let later = Told { at: "2020-01-01T06:05:00Z", calls: "9", ..TOLD };
    let next = async |told| {
        let (listed, since, left) = counted(told, Some(&first)).await;
        (listed, since.is_some(), left.is_some())
    };
    let (listed, since, _) = counted(later, Some(&first)).await;
    assert_eq!((listed, since), (1, Some(canonical_time(TOLD.at).unwrap())));
    let pooled = Told { backends: ["778"; 2], ..later };
    assert_eq!(next(pooled).await, (1, true, true), "another session of the same node");

    for (other, why) in [
        (Told { node: OTHER_NODE, ..later }, "the address led to another node, which counts for itself"),
        (Told { started: "2020-01-01T06:03:00Z", ..later }, "the node has restarted"),
        (Told { reset: Some("2020-01-01T06:03:00Z"), ..later }, "somebody set the counters to zero"),
        (Told { without: "docdb_rows_scanned", ..later }, "the extension counts something else now"),
        (Told { reset: None, ..later }, "nobody knows whether they were set to zero"),
    ] {
        assert_eq!(next(other).await, (2, false, true), "{why}");
    }

    let moved = Told { backends: ["777", "778"], ..later };
    assert_eq!(next(moved).await, (1, true, false), "another session at the end isn't one read");
    assert_eq!(next(Told { notices: 1, ..later }).await, (1, true, false), "the node warned that something is missing");
    assert_eq!(next(Told { full: true, ..later }).await, (1, true, false), "a statement was left out");
}

#[tokio::test]
async fn a_node_that_doesnt_say_since_when_it_counts_is_never_compared() {
    let old = Told { reset: None, ..TOLD };
    let (_, _, first) = counted(old, None).await;
    let later = Told { at: "2020-01-01T06:05:00Z", calls: "9", ..old };
    let (listed, since, _) = counted(later, first.as_ref()).await;
    assert_eq!((listed, since), (2, None));
}

#[tokio::test]
async fn a_node_with_more_statements_than_a_read_lists_gives_the_most_expensive_ones_and_the_sums_of_all() {
    use culprit_model::{MeasurementScope, runtime_measurement::MeasurementValue};
    let statement = statement("7", super::fixture::NOW, "41", &[]);
    for (statements, chosen) in [("20048", true), ("5001", true), ("5000", false)] {
        let budget = CollectionBudget::default();
        let mut capture =
            PageCapture::new(HOST.into(), PORT, fixture_owner(), PageRead::of::<StatementCounters>(), budget);
        let mut replies = instrumented(NODE, STARTED);
        replies.push(Ok(vec![row(&[("trusted", Some("t"))])]));
        replies.push(Ok(known_columns().iter().map(|name| row(&[("attname", Some(name))])).collect()));
        replies.push(Ok(vec![survey(statements)]));
        let mut reader = scripted(replies);
        let header = capture.describe(&mut reader, Approval::default()).await.unwrap();
        assert!(reader.replies.is_empty());
        let request = capture.request().unwrap();
        assert_eq!(request.sql.contains("(s.total_exec_time)::float8>0.25::float8 OR (s.calls)::float8>40"), chosen);
        assert_eq!(request.sql.ends_with("LIMIT 5000"), chosen, "{}", request.sql);
        let listed = capture.decode(std::slice::from_ref(&statement), false).unwrap();
        assert!(matches!(listed.as_slice(), [PageRow::StatementCounters(_)]));
        let mut rows = capture.decode(&[], true).unwrap();
        let Some(PageRow::StatementPopulation(all)) = rows.pop() else { panic!("the sums come last") };
        assert!(rows.is_empty());
        let all = header.population(all).unwrap();
        assert_eq!((all.scope, &all.since), (MeasurementScope::Node, &None));
        let totals: Vec<_> = all.totals.iter().map(|total| total.total.clone()).collect();
        if chosen {
            assert_eq!(all.statements, statements.parse::<u32>().unwrap());
            let [calls, returned] = [9_007_199_254_740_993, 12].map(MeasurementValue::count);
            assert_eq!(totals, [calls, returned, MeasurementValue::Real(250.5)], "the node's own sums");
        } else {
            assert_eq!(all.statements, 1);
            assert_eq!(totals[..2], [41, 3].map(MeasurementValue::count));
        }
    }
}

/// What the polls have learned from sessions of any node.
struct Sessions {
    is_broken: bool,
}

#[async_trait::async_trait]
impl SeenStatements for Sessions {
    async fn known(&self, _: &CollectionTarget, ids: &[String]) -> Result<Vec<Option<SeenStatement>>> {
        if self.is_broken {
            return Err(CollectionStop::StorageFailed.error());
        }
        let seen = |id: &String| SeenStatement {
            query_id: id.clone(),
            user_id: "10".into(),
            seen_at: culprit_model::UtcInstant::parse(super::fixture::NOW).unwrap(),
            origin: culprit_model::workload::StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: None,
            sql: culprit_model::plan::DefinitionPayload::from_redacted_text(format!("SELECT {id}")),
        };
        Ok(ids.iter().map(|id| Some(seen(id))).collect())
    }
    async fn keep(&self, _: &CollectionTarget, _: Vec<SeenStatement>) -> Result<()> {
        panic!("a read of the counters only asks what the polls have learned")
    }
}

#[tokio::test]
async fn a_read_of_a_node_brings_the_sql_that_sessions_have_shown_of_its_statements() {
    for is_broken in [false, true] {
        let mut capture = PageCapture::new(
            HOST.into(),
            PORT,
            fixture_owner(),
            PageRead::of::<StatementCounters>(),
            CollectionBudget::default(),
        );
        let mut replies = instrumented(NODE, STARTED);
        replies.push(Ok(vec![row(&[("trusted", Some("t"))])]));
        replies.push(Ok(known_columns().iter().map(|name| row(&[("attname", Some(name))])).collect()));
        replies.push(Ok(vec![survey("2")]));
        replies.extend(instrumented(NODE, STARTED));
        let mut reader = scripted(replies);
        let mut header = capture.describe(&mut reader, Approval::default()).await.unwrap();
        let rows = ["7", "8"].map(|id| statement(id, super::fixture::NOW, "41", &[]));
        capture.decode(&rows, true).unwrap();
        let sessions = Sessions { is_broken };
        let mut known = async || match capture.known_statements(&sessions).await {
            Some(PageRow::ShownStatements(known)) => known,
            Some(_) => panic!("only texts"),
            None => vec![],
        };
        if !is_broken {
            let shown = header.shown(known().await, &Capture).unwrap();
            assert!(shown.is_valid() && shown.scope == culprit_model::MeasurementScope::Node);
            let mut texts: Vec<_> = shown.definitions.iter().map(|one| one.sql.whole_text().unwrap()).collect();
            texts.sort_unstable();
            assert_eq!(texts, ["SELECT 7", "SELECT 8"]);
            assert!(shown.definitions.iter().all(|one| one.matches_source(&Capture).unwrap()));
        }
        let known = [known().await, known().await];
        assert!(known.iter().all(|known| known.is_empty() == is_broken));
        if !is_broken {
            let [first, second] = known;
            header.read = PageRead::of::<StatementDefinitions>();
            assert!(header.shown(first, &Capture).is_err());
            (header.read, header.node) = (PageRead::of::<StatementCounters>(), OTHER_NODE.into());
            assert!(header.shown(second, &Capture).is_err(), "each node counts for itself");
        }
        let scopes = capture.recheck(&mut reader, Approval::default()).await.unwrap().scopes;
        assert!(scopes[0].is_whole(), "the counters are worth the same without their SQL");
        let [SnapshotScope::Available { unread_texts, .. }] = scopes.as_slice() else { panic!("one source") };
        let not_stored = UnreadAnswer::Stopped(CollectionStop::StorageFailed);
        assert_eq!(*unread_texts, is_broken.then_some(not_stored));
    }
}

/// It has just started, or somebody has reset its statistics.
#[tokio::test]
async fn a_node_that_has_no_statement_yet_is_read_in_full() {
    let mut replies = instrumented(NODE, STARTED);
    replies.push(Ok(vec![row(&[("trusted", Some("t"))])]));
    replies.push(Ok(known_columns().iter().map(|name| row(&[("attname", Some(name))])).collect()));
    let sums = ["w0", "w1", "w2", "w3", "w4", "calls", "rows", "total_exec_time"].map(|sum| (sum, None));
    replies.push(Ok(vec![row(&[&[("statements", Some("0"))][..], &sums].concat())]));
    let mut capture = PageCapture::new(
        HOST.into(),
        PORT,
        fixture_owner(),
        PageRead::of::<StatementCounters>(),
        CollectionBudget::default(),
    );
    capture.describe(&mut scripted(replies), Approval::default()).await.unwrap();
    assert!(capture.decode(&[], true).unwrap().is_empty());
}

#[tokio::test]
async fn operational_cancellation_stops_before_another_native_read_and_exposes_no_partial_batch() {
    let mut replies = instrumented(NODE, STARTED);
    replies.push(Err(CollectionStop::Cancelled.error()));
    let mut reader = scripted(replies);
    let mut capture = OperationalCapture::new(HOST.into(), PORT, CollectionBudget::default());
    capture.describe(&mut reader, Approval::default()).await.unwrap();
    let error = capture.begin(&mut reader).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert!(capture.take_rows().is_err());
    assert!(capture.recheck(&mut reader, Approval::default()).await.is_err());
    assert_eq!(reader.calls.len(), 3);
}

/// The node has 700 sessions, and the poll takes one of them.
#[tokio::test]
async fn a_poll_that_was_cut_off_knows_how_many_run_something_unless_the_node_warned_it() {
    let session = |pid| {
        row(&[
            ("observed_at", Some(NOW)),
            ("pid", Some(pid)),
            ("backend_type", Some("client backend")),
            ("backend_start", Some(BACKEND)),
            ("query_start", Some(REQUEST)),
            ("database_oid", Some("42")),
            ("database", Some("shop")),
            ("state", Some("active")),
            ("rows_in_scope", Some("700")),
            ("running_rows", Some("1")),
        ])
    };
    let budget = CollectionBudget { max_snapshot_rows: 1, ..Default::default() };
    let server = || Ok(vec![server_row(&[("started", Some(STARTED)), ("node", Some(NODE)), ("backend", Some("777"))])]);
    // The second answer has the sessions.
    for (warns_with, running) in [(None, Some(1)), (Some(2), None)] {
        let replies = vec![server(), Ok(vec![session("7"), session("8")]), server()];
        let mut reader = Reader { warns_with, ..scripted(replies) };
        let polled = activity::capture(&mut reader, HOST, PORT, &budget, Approval::default()).await.unwrap();
        let polled = polled.frame.snapshot;
        assert_eq!((polled.cut_off(), polled.counted.running), (Some((1, 700)), running));
        assert_eq!(polled.can_show_absence(), running.is_some());
        // A warning adds to the session total. A decrease also looks like a changed count to the poller.
        assert_eq!(reader.notices(), u64::from(warns_with.is_some()));
    }
}

#[tokio::test]
async fn a_poll_is_whole_only_if_nothing_says_that_a_session_is_missing() {
    let session = |state| {
        row(&[
            ("observed_at", Some(NOW)),
            ("pid", Some("7")),
            ("backend_type", Some("client backend")),
            ("backend_start", Some(BACKEND)),
            ("query_start", Some(REQUEST)),
            ("database_oid", Some("42")),
            ("database", Some("shop")),
            ("state", Some(state)),
        ])
    };
    let server = |all_stats| {
        let who = [("started", Some(STARTED)), ("node", Some(NODE)), ("backend", Some("777"))];
        Ok(vec![server_row(&[&who[..], &[("all_stats", Some(all_stats))]].concat())])
    };
    let left_out = Some(WhyPartial::LeftOut);
    let missing = Some(CollectionStop::SourceUnavailable);
    for (what, warns_with, state, all_stats, expected) in [
        ("nothing is missing", None, "active", "t", (None, None)),
        ("the node warned", Some(2), "active", "t", (left_out, missing)),
        ("a session hides its work", None, "disabled", "t", (left_out, missing)),
        ("the login may not see all", None, "active", "f", (None, missing)),
    ] {
        let replies = vec![server(all_stats), Ok(vec![session(state)]), server(all_stats)];
        let mut reader = Reader { warns_with, ..scripted(replies) };
        let budget = CollectionBudget::default();
        let polled = activity::capture(&mut reader, HOST, PORT, &budget, Approval::default()).await.unwrap();
        let coverage = polled.frame.snapshot.coverage;
        assert_eq!((coverage.why_partial, coverage.stopped), expected, "{what}");
    }
}

#[tokio::test]
async fn ambiguous_activity_is_never_permission_to_plan() {
    let mut replies = local_probe();
    let observation = row(&[("state", Some("active")), ("query", Some("SELECT 1")), ("own", Some("t"))]);
    replies.push(Ok(vec![observation.clone(), observation]));
    let mut reader = scripted(replies);
    let session = format!("{NODE}/42/{BACKEND}");
    let result = Request::parse(&session).unwrap().observe(&mut reader, true, fixture_owner()).await;
    assert!(result.is_err());
    assert_eq!(reader.calls.len(), 3);
}

#[tokio::test]
async fn an_ambiguous_extension_schema_never_becomes_an_owned_statement() {
    let schema = row(&[("schema", Some("public"))]);
    let mut reader = scripted(vec![Ok(vec![schema.clone(), schema])]);
    let result = trust::own_ysql_text_from(&mut reader, "42", false, fixture_owner().spec()).await;
    assert!(result.is_err());
    assert_eq!(reader.calls.len(), 1);
}

#[tokio::test]
async fn pooled_or_unknown_session_cannot_host_virtual_indexes() {
    for rows in [vec![], vec![row(&[("backend_type", Some("yb-conn-mgr worker connection"))])]] {
        assert!(probe::require_virtual_index_session(&mut scripted(vec![Ok(rows)])).await.is_err());
    }
    let backend = row(&[("backend_type", Some("client backend"))]);
    assert!(probe::require_virtual_index_session(&mut scripted(vec![Ok(vec![backend])])).await.is_ok());
}

#[test]
fn stored_plan_keys_accept_only_signed_native_ids_before_acquisition() {
    assert!(StoredPlan::parse("-42", "-7").is_ok());
    assert!(StoredPlan::parse("", "7").is_err());
    assert!(StoredPlan::parse("42", "18446744073709551615").is_err());
}

#[tokio::test]
async fn typed_waits_use_measured_time_and_never_promote_missing_state_to_a_known_count() {
    let mut replies = local_probe();
    for _ in 0..2 {
        replies.push(Ok(vec![
            row(&[
                ("state", Some("active")),
                ("kind", Some("RPCWait")),
                ("event", Some("CatalogRead")),
                ("n", Some("2")),
            ]),
            row(&[("state", None), ("n", Some("42"))]),
        ]));
    }
    let clock = Cell::new(Instant::now());
    let mut reader = scripted(replies);
    let sample = WaitWindow::new(1)
        .unwrap()
        .observe(
            &mut reader,
            || clock.get(),
            |deadline| {
                clock.set(deadline + Duration::from_millis(250));
                std::future::ready(())
            },
        )
        .await
        .unwrap();
    assert_eq!(sample.seconds, 1.25);
    assert_eq!(sample.total_ms, 2_500.0);
    assert_eq!(sample.active_sessions, None);
    assert_eq!(sample.categories.len(), 1);
    assert_eq!(sample.categories[0].category, Some(WaitClass::Rpc));
    assert!(reader.replies.is_empty());
}

#[tokio::test]
async fn catalog_estimates_keep_their_database_node_and_relation_type() {
    use crate::{
        catalog_scan::{OriginalCatalogRow, OriginalRelation},
        paged_capture::PageRow,
    };
    use culprit_model::{
        MeasurementScope, NativeIdentity, catalog::CatalogEvidence, runtime_measurement::MeasurementValue,
    };
    let mut capture =
        PageCapture::new(HOST.into(), PORT, fixture_owner(), PageRead::of::<Tables>(), CollectionBudget::default());
    let mut reader = scripted(identified(Some(NODE), STARTED));
    let header = capture.describe(&mut reader, Approval::default()).await.unwrap();
    let relation = |kind, db: &str, estimate| {
        PageRow::Relation(OriginalCatalogRow {
            identity: NativeIdentity::new("23").qualified("database_oid", db),
            relation: kind,
            properties: [("name".into(), "orders".into())].into(),
            digests: Default::default(),
            estimate,
            reads: None,
        })
    };
    let table = relation(OriginalRelation::Table, "42", Some(13.5));
    let CatalogEvidence::Counters(observed) = header.catalog(table).unwrap() else { panic!("missing counters") };
    assert_eq!(observed.catalog.object_type, "docdb-table");
    assert_eq!(observed.catalog.identity.qualifiers["node"], NODE);
    assert_eq!(observed.catalog.identity, observed.counters.identity);
    assert_eq!(observed.counters.scope, MeasurementScope::Node);
    assert_eq!(observed.counters.counters[0].value, MeasurementValue::Real(13.5));
    let without_estimate = relation(OriginalRelation::Table, "42", None);
    let CatalogEvidence::Counters(unknown) = header.catalog(without_estimate).unwrap() else {
        panic!("missing counters")
    };
    assert!(unknown.counters.counters.is_empty());
    assert!(header.catalog(relation(OriginalRelation::Table, "99", None)).is_err());
    assert!(header.catalog(relation(OriginalRelation::Index, "42", None)).is_err());
}

/// A capture that reaches its row limit keeps the rows that it has and says that there are more.
#[tokio::test]
async fn a_node_with_more_tables_than_a_capture_takes_gives_the_first_ones() {
    let table = |oid: &str, all: &str| {
        row(&[
            ("all_rows", Some(all)),
            ("native_id", Some(oid)),
            ("row_estimate", None),
            ("schema_name", Some("shop")),
            ("name", Some("orders")),
            ("kind", Some("r")),
            ("persistence", Some("p")),
            ("partition_of", None),
            ("has_pk", Some("t")),
            ("owner_oid", Some("10")),
        ])
    };
    for (rows, all, left_out) in [(2, "2", None), (3, "700", Some(SourcePart::FirstRows { of: Some(700) }))] {
        let budget = CollectionBudget { max_snapshot_rows: 2, ..Default::default() };
        let recipe = PageRead::of::<Tables>();
        let mut capture = PageCapture::new(HOST.into(), PORT, fixture_owner(), recipe, budget);
        let mut replies = identified(Some(NODE), STARTED);
        replies.extend(identified(Some(NODE), STARTED));
        let mut reader = scripted(replies);
        capture.describe(&mut reader, Approval::default()).await.unwrap();
        let request = capture.request().unwrap();
        let largest_first = crate::family::catalog::largest_first("c");
        assert!(request.sql.ends_with(&format!("ORDER BY {largest_first} LIMIT 3")), "{}", request.sql);
        assert_eq!(request.limit, 3);
        let tables = (1..=rows).map(|oid| table(&oid.to_string(), all)).collect::<Vec<_>>();
        assert_eq!(capture.decode(&tables, true).unwrap().len(), rows);
        let scopes = capture.recheck(&mut reader, Approval::default()).await.unwrap().scopes;
        let [SnapshotScope::Available { part, .. }] = scopes.as_slice() else { panic!("one source") };
        assert_eq!(part, &left_out, "{rows}");
    }
}

/// Its time for all plans is over at the given step: 0 is the history, 1 are its plans, and 2 asks who the login is.
struct Planner {
    steps: AtomicUsize,
    over_at: usize,
    /// `None` if the node refuses to plan anything.
    plan: Option<&'static str>,
}

impl ScanDriver for Planner {
    type Elapsed = ();
    fn target(&self) -> Target<'_> {
        Target { owner: fixture_owner(), host: HOST, port: PORT, environment: Default::default() }
    }
    fn plan_deadline(&self) -> Instant {
        Instant::now()
    }
    fn deadline_in(&self, _: Duration) -> Instant {
        unreachable!("only the lists of a check have such a deadline")
    }
    async fn read_list(
        &self,
        _: &mut impl NoticeRead,
        _: PageRead,
    ) -> Result<(Vec<super::OwnRow>, culprit_model::StateSourceCoverage)> {
        unreachable!("only plans are read here")
    }
    async fn estimate(&self, _: &str) -> Result<crate::plan_capture::YugabytePlan> {
        let refused = || Error::new(ErrorCode::QueryFailed, "fixture");
        self.plan.map(|plan| decode_stored(plan).unwrap()).ok_or_else(refused)
    }
    async fn until<T: Send>(
        &self,
        _: Instant,
        work: impl Future<Output = T> + Send,
    ) -> std::result::Result<T, Self::Elapsed> {
        if self.steps.fetch_add(1, Ordering::Relaxed) == self.over_at { Err(()) } else { Ok(work.await) }
    }
    async fn observe_substep<T: Send>(&self, work: impl Future<Output = Result<T>> + Send) -> Result<T> {
        work.await
    }
}

/// A scan that found these statements.
fn workload_of(ids: impl IntoIterator<Item = String>) -> crate::scan::YugabyteWorkload {
    let query = |id| {
        serde_json::json!({
            "id": id, "text": "SELECT 1", "executions": 1.0, "total_time_ms": 1.0, "mean_time_ms": 1.0, "plans": [],
            "waits": [],
        })
    };
    let queries = ids.into_iter().map(query).collect::<Vec<_>>();
    serde_json::from_value(serde_json::json!({
        "source": "fixture", "windowed": false, "total_time_ms": 1.0, "total_executions": 1.0, "query_count": 1.0,
        "queries": queries,
    }))
    .unwrap()
}

/// Who the login is stays open for one of two reasons, and neither says anything about its rights.
#[tokio::test]
async fn plans_that_ran_out_of_time_are_not_missing_for_a_right() {
    let note = |id: culprit_model::i18n::Message| id.render();
    let over = note(culprit_model::message!("provider.yugabyte.coverage.plans_deadline"));
    let unknown = note(culprit_model::message!("provider.yugabyte.coverage.plan_permissions"));
    let failed = note(culprit_model::message!("provider.yugabyte.coverage.plans_failed"));
    let stopped = || CollectionStop::TimedOut.error();
    let ordinary = || Ok(vec![row(&[("elevated", Some("f"))])]);
    for (over_at, reply, expected) in [
        (2, None, vec![over.clone()]),
        (9, Some(Err(stopped())), vec![unknown, note(stopped().message_source())]),
        // An ordinary login plans its statements. The time can also end there, or the statement can fail.
        (3, Some(ordinary()), vec![over]),
        (9, Some(ordinary()), vec![failed]),
    ] {
        let probe = probe::read_from(&mut scripted(local_probe())).await.unwrap();
        let mut workload = workload_of(["orders".into()]);
        let mut reader = scripted(reply.into_iter().collect());
        let mut coverage = culprit_model::Coverage::default();
        let driver = Planner { steps: AtomicUsize::new(0), over_at, plan: None };
        capture_plans(&driver, &mut reader, &probe, &mut workload, 1, &mut coverage).await;
        assert!(reader.replies.is_empty());
        let notes = coverage.finish().2.into_iter().filter(|note| note.collector == "YSQL plans");
        assert_eq!(notes.map(|note| note.message.to_string()).collect::<Vec<_>>(), expected, "step {over_at}");
    }
}

/// The one plan that the node kept for a statement is as good as one that it makes now.
#[tokio::test]
async fn a_scan_has_plans_as_soon_as_one_statement_has_one() {
    const PLAN: &str = r#"[{"Plan":{"Node Type":"Result","Total Cost":0.01,"Plan Rows":1}}]"#;
    let allowed = || Ok(vec![row(&[("allowed", Some("t"))])]);
    let of_the_statement = |fields: &[(&str, Option<&str>)]| {
        Ok(vec![row(&[&[("query", Some("42")), ("id", Some("7"))], fields].concat())])
    };
    let counted = ["calls", "total_ms", "mean_ms", "max_ms"].map(|name| (name, Some("1")));
    let used = [("first", None), ("last", None)];
    for (kept, planned) in [(false, false), (false, true), (true, false), (true, true)] {
        let history = || vec![of_the_statement(&[&counted[..], &used].concat()), allowed()];
        let bodies = || vec![of_the_statement(&[("plan", Some(PLAN))]), allowed()];
        let mut replies = if kept { [history(), bodies()].concat() } else { vec![] };
        replies.push(Ok(vec![row(&[("elevated", Some("f"))])]));
        let (mut reader, mut workload) = (scripted(replies), workload_of([if kept { "42" } else { "orders" }.into()]));
        let probe = probe::read_from(&mut scripted(local_probe())).await.unwrap();
        let mut coverage = culprit_model::Coverage::default();
        let driver = Planner { steps: AtomicUsize::new(0), over_at: 9, plan: planned.then_some(PLAN) };
        capture_plans(&driver, &mut reader, &probe, &mut workload, 1, &mut coverage).await;
        assert!(reader.replies.is_empty());
        let plans = [Capability::QueryPlans, Capability::EstimatedPlans];
        let expected = if kept || planned { plans.to_vec() } else { vec![] };
        let have = coverage.finish().0.into_iter().filter(|one| plans.contains(one)).collect::<Vec<_>>();
        assert_eq!(have, expected, "kept: {kept}, planned: {planned}");
    }
}

#[tokio::test]
async fn a_scan_plans_no_more_than_a_thousand_statements() {
    let probe = probe::read_from(&mut scripted(local_probe())).await.unwrap();
    let mut workload = workload_of((0..1_001).map(|at| format!("statement {at}")));
    let mut reader = scripted(vec![Ok(vec![row(&[("elevated", Some("f"))])])]);
    let driver = Planner { steps: AtomicUsize::new(0), over_at: usize::MAX, plan: None };
    capture_plans(&driver, &mut reader, &probe, &mut workload, 5_000, &mut Default::default()).await;
    // The history, its plans and who the login is come before them.
    assert_eq!(driver.steps.into_inner(), 3 + 1_000);
}
