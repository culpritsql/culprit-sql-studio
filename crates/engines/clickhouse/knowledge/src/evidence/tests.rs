use super::*;
use crate::reads::execution::tests::finished_run;
use culprit_check_kit::incident_limit::Extent;
use culprit_model::{
    i18n::{Message, MessageValue},
    own_facts::ShareOwn,
};

pub(crate) fn failed_insert() -> ClickHouseFailure {
    serde_json::from_str(
        r#"{
        "node":"node","database":"demo","query_id":"write","initial_query_id":"",
        "family":"42","started_us":1799880000000000,"ended_us":1799880000500000,
        "query_duration_ms":500,"outcome":"ExceptionWhileProcessing","exception_code":252,
        "exception_name":"TOO_MANY_PARTS","tables":["demo.events"],"total_tables":1,
        "read_rows":0,"read_bytes":0,"written_rows":0,"written_bytes":0,"memory_usage":0,"profile":{}
    }"#,
    )
    .unwrap()
}

/// The server lists each of them also while nothing is wrong.
#[test]
fn a_mutation_a_replication_task_and_a_distributed_queue_need_both_signs_of_their_trouble() {
    let mutation = |last_failure_seconds, latest_failed_part: &str| {
        let row = ClickHouseMutation {
            node: "node".into(),
            database: "demo".into(),
            table: "events".into(),
            mutation_id: "mutation_7.txt".into(),
            created_seconds: 100,
            parts_to_do: 1,
            latest_failed_part: latest_failed_part.into(),
            last_failure_seconds,
        };
        ClickHouseObservation::Mutation(row).incident()
    };
    assert_eq!(mutation(500, "all_1_1_0"), Some(ClickHouseIncident::MutationFailure));
    assert_eq!([mutation(0, "all_1_1_0"), mutation(500, ""), mutation(0, "")], [None; 3]);

    let task = |has_exception, num_tries| {
        let row = ClickHouseReplicationTask {
            node: "node".into(),
            database: "demo".into(),
            table: "events".into(),
            replica_name: "replica".into(),
            source_replica: None,
            node_name: "queue-0000000001".into(),
            task_type: "GET_PART".into(),
            num_tries,
            num_postponed: 0,
            created_seconds: 100,
            attempted_seconds: 500,
            has_exception,
            postpone_reason: None,
        };
        ClickHouseObservation::ReplicationTask(row).incident()
    };
    assert_eq!(task(1, 3), Some(ClickHouseIncident::ReplicationRetry));
    assert_eq!([task(0, 3), task(1, 0), task(0, 0)], [None; 3]);

    let queue = |is_blocked, data_files| {
        let row = ClickHouseDistributedQueue {
            node: "node".into(),
            database: "demo".into(),
            table: "events".into(),
            queue_id: "0a".repeat(32),
            is_blocked,
            error_count: 0,
            data_files,
            data_compressed_bytes: 0,
            last_error_seconds: 0,
        };
        ClickHouseObservation::DistributedQueue(row).incident()
    };
    assert_eq!(queue(1, 4), Some(ClickHouseIncident::DistributedSendBlocked));
    assert_eq!([queue(0, 4), queue(1, 0), queue(0, 0)], [None; 3]);
}

#[test]
fn recurring_faults_keep_distinct_requests_and_separate_unrelated_families() {
    let first = failed_insert();
    let mut second = first.clone();
    second.query_id = "second-insert".into();
    let first = ClickHouseObservation::Failure(first);
    let second_point = ClickHouseObservation::Failure(second.clone());
    assert_ne!(first.identity(), second_point.identity());
    assert_eq!(first.incident_subject(), second_point.incident_subject());
    second.family = "12".into();
    assert_ne!(first.incident_subject(), ClickHouseObservation::Failure(second).incident_subject());
}
#[test]
fn failed_flush_reconciles_client_and_buffer_records_only_with_a_unique_execution() {
    let base = failed_insert();
    let mut flush = base.clone();
    flush.query_id = "flush-1".into();
    flush.tables = vec![format!("{}.events", base.database)];
    let make_attempt = |node: &str| {
        ClickHouseObservation::AsyncInsert(ClickHouseAsyncInsert {
            node: node.into(),
            database: base.database.clone(),
            table: "events".into(),
            query_id: "client-1".into(),
            flush_query_id: Some("flush-1".into()),
            status: "FlushError".into(),
            queued_us: base.started_us,
            flushed_us: Some(base.ended_us),
            bytes: 8,
        })
    };
    let attempt = make_attempt(&base.node);
    let foreign = make_attempt("other-node");
    let mut client = flush.clone();
    client.query_id = "client-1".into();
    let flush = ClickHouseObservation::Failure(flush);
    let client = ClickHouseObservation::Failure(client);
    let links = ClickHouseInsertFailures::from_capture([&client, &flush, &attempt, &foreign].into_iter());
    assert!(links.is_represented(&attempt));
    assert!(links.is_represented(&client));
    assert!(!links.is_represented(&flush));
    assert!(!links.is_represented(&foreign));
    let ambiguous = ClickHouseInsertFailures::from_capture([&flush, &flush, &attempt].into_iter());
    assert!(!ambiguous.is_represented(&attempt));
    let ClickHouseObservation::Failure(flush) = flush else { unreachable!() };
    let another_table = ClickHouseFailure { tables: vec!["demo.other".into()], ..flush.clone() };
    let another_time = ClickHouseFailure { started_us: flush.started_us - 9, ended_us: flush.started_us - 1, ..flush };
    for other in [another_table, another_time].map(ClickHouseObservation::Failure) {
        let links = ClickHouseInsertFailures::from_capture([&other, &attempt].into_iter());
        assert!(!links.is_represented(&attempt), "{other:?}");
    }
}

/// The server finds no run by what only stands for its ID, and one of another database is no answer about this one.
#[test]
fn a_run_is_looked_up_only_by_its_own_id_and_in_its_own_database() {
    let failure = failed_insert();
    let target = database(&failure.request());
    let finds = |failure: &ClickHouseFailure, target: &DatabaseIdentity| {
        ClickHouseObservation::Failure(failure.clone()).execution_lookup(target).is_some()
    };
    assert!(finds(&failure, &target));
    assert!(!finds(&ClickHouseFailure { query_id: readable_id("two\nlines"), ..failure.clone() }, &target));
    assert!(!finds(&failure, &DatabaseIdentity { database: "other".into(), ..target }));
}

pub(crate) fn database(request: &ClickHouseRequestIdentity) -> DatabaseIdentity {
    let node = Some(request.node.clone());
    DatabaseIdentity {
        incarnation: Some("test-incarnation".into()),
        ..DatabaseIdentity::server(culprit_clickhouse_portable::ID, &request.database, "example.org", 8443, node)
    }
}

/// The log of asynchronous inserts and the one of views have the ID of the query, and one moment of it.
#[test]
fn a_run_that_another_log_names_is_the_one_of_its_id_that_was_there_then() {
    let source = failed_insert();
    let view = ClickHouseObservation::ViewEvent(ClickHouseViewEvent {
        node: source.node.clone(),
        database: source.database.clone(),
        view_name: "demo.days".into(),
        view_target: "demo.totals".into(),
        initial_query_id: source.query_id.clone(),
        ended_us: source.started_us,
        view_duration_ms: CLICKHOUSE_SLOW_VIEW_MS,
        outcome: "QueryFinish".into(),
        exception_code: 0,
        read_rows: 100,
        written_rows: 8,
        cpu_us: None,
    });
    let at = source.started_us;
    let run = |started_us, ended_us| ClickHouseRequestIdentity { started_us, ended_us, ..source.request() };
    let (minute, day) = (60_000_000, 86_400_000_000);
    for point in [async_insert("FlushError", "orders"), view] {
        let asked = point.execution_lookup(&database(&source.request())).unwrap();
        assert_eq!(asked.mentioned, Some(ClickHouseMention::Ran));
        for right in [run(at, at), run(at - day, at + 10 * minute), run(at - 2 * minute, at - minute)] {
            assert!(asked.is_about(&right), "{right:?}");
        }
        let other = |change: fn(&mut ClickHouseRequestIdentity)| {
            let mut other = run(at, at);
            change(&mut other);
            other
        };
        for wrong in [
            run(at + 1, at + 1),
            run(at, at + 10 * minute + 1),
            run(at - 2 * minute, at - minute - 1),
            other(|run| run.query_id = "read".into()),
            other(|run| run.node = "node-2".into()),
            other(|run| run.database = "other".into()),
        ] {
            assert!(!asked.is_about(&wrong), "{wrong:?}");
        }
    }
    let asked = ClickHouseObservation::Failure(source.clone()).execution_lookup(&database(&source.request())).unwrap();
    assert_eq!(asked.mentioned, None);
    assert!(asked.is_about(&source.request()));
    for wrong in [run(at - 1, source.ended_us), run(at, source.ended_us - 1), run(at, source.ended_us + 1)] {
        assert!(!asked.is_about(&wrong), "its own log has both of its times: {wrong:?}");
    }
}

/// Only the logs put such a name in quotes, and every sentence has it as a statement needs it.
#[test]
fn a_table_whose_name_needs_quotes_is_the_same_one_in_every_row_and_sentence() {
    let mut failure = failed_insert();
    failure.tables = vec!["demo.`my-events`".into()];
    let target = database(&failure.request());
    let minute = ClickHousePartsMinute {
        node: failure.node.clone(),
        database: failure.database.clone(),
        minute: failure.ended_us / 60_000_000 * 60 - 60,
        table: "my-events".into(),
        new_parts: 300,
        merged_parts: 1,
        inserted_rows: 300,
        merge_input_parts: 2,
    };
    let view: ClickHouseViewEvent = serde_json::from_value(serde_json::json!({
        "node": "node", "database": "demo", "view_name": "demo.`my-days`", "view_target": "other.`my totals`",
        "initial_query_id": "write", "ended_us": failure.ended_us, "view_duration_ms": 1_500, "exception_code": 6,
        "outcome": "ExceptionWhileProcessing", "read_rows": 1, "written_rows": 0,
    }))
    .unwrap();
    let view = ClickHouseObservation::ViewEvent(view);
    assert!(view.is_valid());
    let failure = ClickHouseObservation::Failure(failure);
    assert_eq!(failure.execution_lookup(&target).unwrap().table.as_deref(), Some("my-events"));
    assert!(failure.preceding_parts(&minute));
    assert!(!failure.preceding_parts(&ClickHousePartsMinute { table: "my-event".into(), ..minute }));
    let replica: ClickHouseReplica = serde_json::from_value(serde_json::json!({
        "node": "node", "database": "demo", "table": "my-events", "replica_name": "r1", "is_readonly": 0,
        "is_session_expired": 0, "queue_size": 3, "oldest_seconds": 9, "absolute_delay": 900, "read_seconds": 1_799_880_000,
    }))
    .unwrap();
    let replica = replica.summary_message(None).render();
    assert!(replica.contains("demo.`my-events`"), "{replica}");
    for shares in 0..3 {
        let mut shared = view.clone();
        (0..shares).for_each(|_| shared.redact_for_sharing(&mut Default::default()).unwrap());
        let message = shared.summary_message();
        let said = message.render();
        assert!(said.contains("demo.`my-days`") && said.contains("other.`my totals`"), "{said}");
        let Message::Catalog { arguments, .. } = message else { panic!("{message:?}") };
        assert!(
            !arguments.values().any(|value| matches!(value, MessageValue::EngineError(_))),
            "a shared copy hides one"
        );
    }
}

#[test]
fn shared_execution_examples_and_views_keep_their_names_and_hide_an_unknown_exception() {
    use culprit_model::{REDACTED_PLACEHOLDER, redact::HiddenValues};
    let mut hidden = HiddenValues::default();
    let mut failure = failed_insert();
    failure.database = "private.events_db".into();
    failure.exception_name = "PRIVATE_ENGINE_DETAIL".into();
    let mut examples = ClickHouseQueryResources { examples: vec![finished_run(&failure)], ..Default::default() };
    let mut view = ClickHouseObservation::ViewEvent(ClickHouseViewEvent {
        node: failure.node.clone(),
        database: failure.database.clone(),
        view_name: "private.events_db.sales".into(),
        view_target: "unrelated_db.totals".into(),
        initial_query_id: failure.query_id.clone(),
        ended_us: failure.ended_us,
        view_duration_ms: CLICKHOUSE_SLOW_VIEW_MS,
        outcome: "QueryFinish".into(),
        exception_code: 0,
        read_rows: 100,
        written_rows: 8,
        cpu_us: Some(700_000),
    });
    let mut failure = ClickHouseObservation::Failure(failure);
    assert!(view.is_valid());
    assert!(examples.examples[0].is_valid());
    for _ in 0..2 {
        examples.share(culprit_clickhouse_portable::PROFILE.grammar());
        let example = &examples.examples[0];
        assert!(example.is_valid());
        assert_eq!(example.focus.database, "private.events_db");
        assert_eq!(example.tables, ["private.events_db.events", "unrelated_db.checkout"]);
        assert_eq!(example.read_rows, 13);
        assert_eq!(example.endpoint.as_deref(), Some("private_endpoint"));
        let client = example.client.as_ref().unwrap();
        assert_eq!(client.user.as_deref(), Some("shop"));
        assert!(!client.application.as_deref().unwrap().contains("hunter2"));
        let statement = example.statement.as_ref().unwrap().whole_text().unwrap();
        assert!(
            statement.starts_with("SELECT * FROM checkout WHERE id = ") && !statement.contains("41"),
            "{statement}"
        );
        view.redact_for_sharing(&mut hidden).unwrap();
        assert!(view.is_valid());
        let ClickHouseObservation::ViewEvent(row) = &view else { unreachable!() };
        assert_eq!(row.database, "private.events_db");
        assert_eq!(row.view_name, "private.events_db.sales");
        assert_eq!(row.view_target, "unrelated_db.totals");
        assert_eq!(row.written_rows, 8);
        failure.redact_for_sharing(&mut hidden).unwrap();
        let ClickHouseObservation::Failure(row) = &failure else { unreachable!() };
        assert_eq!(row.exception_name, REDACTED_PLACEHOLDER);
    }
}

pub(crate) fn async_insert(status: &str, table: &str) -> ClickHouseObservation {
    let source = failed_insert();
    ClickHouseObservation::AsyncInsert(ClickHouseAsyncInsert {
        node: source.node,
        database: source.database,
        table: table.into(),
        query_id: source.query_id,
        flush_query_id: None,
        status: status.into(),
        queued_us: source.started_us,
        flushed_us: Some(source.ended_us),
        bytes: 42,
    })
}

#[test]
fn decoded_clickhouse_tables_keep_one_component_and_refuse_invalid_names_before_projection() {
    let request = failed_insert().request();
    let target = database(&request);
    let scope = |table: &str| ClickhouseFact::ClickHouseInvestigationScope {
        focus: Box::new(ClickHouseInvestigation {
            target: target.clone(),
            request: request.clone(),
            mentioned: None,
            table: Some(table.into()),
            earlier_request: None,
        }),
    };
    let table = "year.2026 events";
    let mut point = async_insert("FlushError", table);
    point.redact_for_sharing(&mut Default::default()).unwrap();
    assert_eq!(point.identity().qualifiers["table"], table);
    let label = culprit_clickhouse_portable::PROFILE.grammar.quote_strict(table).unwrap();
    assert!(point.summary().contains(&label));
    let mut approved = scope(table);
    approved.redact_snapshot_observation(&mut Default::default()).unwrap();
    let ClickhouseFact::ClickHouseInvestigationScope { focus } = approved else { unreachable!() };
    assert_eq!(focus.table.as_deref(), Some(table));
    assert_eq!(focus.target.database, focus.request.database);
    assert!(focus.is_valid());
    for name in [
        "",
        "invalid\u{202e}name",
        "invalid\nname",
        &"x".repeat(culprit_model::dialect::MAX_IDENTIFIER_COMPONENT_BYTES + 1),
    ] {
        let mut point = async_insert("FlushError", name);
        assert_eq!(point.incident(), None);
        assert!(point.redact_for_sharing(&mut Default::default()).is_err());
        assert!(scope(name).redact_snapshot_observation(&mut Default::default()).is_err());
    }
}

/// Whether so many rows of the same trouble in one read are worth an incident.
pub(crate) fn worth_an_incident(row: &ClickHouseObservation, times: usize) -> bool {
    let all = std::iter::repeat_n(row.incident_extent(), times).reduce(Extent::and).unwrap();
    row.incident().expect("it is a trouble").declared().limit.is_reached_by(&all)
}
