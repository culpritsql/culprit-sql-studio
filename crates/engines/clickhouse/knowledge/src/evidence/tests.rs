use super::*;
use crate::test_capture::{node_statement, sending_stop, task_of};
use culprit_check_kit::{incident_limit::Extent, named_parts::named_by};
use culprit_model::{ClientName, derived_diagnosis::DerivedPartKind, own_facts::ShareOwn};
use culprit_protocol::derived_diagnosis::responsibility::{Named, NamedPart, PartEvidence, PartName, StatementPart};

fn failed_insert() -> ClickHouseFailure {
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

#[test]
fn an_unknown_error_is_withheld_and_the_names_and_measurements_stay() {
    let mut row = failed_insert();
    row.exception_name = "PRIVATE_CLICKHOUSE_DETAIL".into();
    let mut message = row.summary_message();
    let original = message.render();
    for detail in [&row.exception_name, &row.node, &row.query_id, &row.database] {
        assert!(original.contains(detail));
    }
    culprit_model::redact::redact_recorded_message(&mut message, &str::to_owned);
    let withheld = culprit_model::REDACTED_PLACEHOLDER;
    let expected = original.replace(&row.exception_name, withheld);
    assert_eq!(message.render(), expected);
    assert_eq!(expected.matches(withheld).count(), 1);
    let shared = message.clone();
    culprit_model::redact::redact_recorded_message(&mut message, &str::to_owned);
    assert_eq!(message, shared);
}

#[test]
fn typed_native_error_families_and_user_cancellation_have_distinct_outcomes() {
    use ClickHouseIncident::*;
    let original = failed_insert();
    for (error, expected) in [
        ("MEMORY_LIMIT_EXCEEDED", Some(MemoryLimit)),
        ("TOO_MANY_PARTS", Some(PartsLimit)),
        ("TOO_MANY_SIMULTANEOUS_QUERIES", Some(ConcurrencyLimit)),
        ("SOCKET_TIMEOUT", Some(Timeout)),
        ("CANNOT_SCHEDULE_TASK", Some(TaskSchedulingFailure)),
        ("DEADLOCK_AVOIDED", Some(DeadlockAvoided)),
        ("NOT_ENOUGH_SPACE", Some(DiskSpace)),
        ("KEEPER_EXCEPTION", Some(Keeper)),
        ("QUOTA_EXCEEDED", Some(QueryLimit)),
        ("NO_ACTIVE_REPLICAS", Some(ReplicaUnavailable)),
        ("NETWORK_ERROR", Some(NetworkFailure)),
        ("TABLE_IS_READ_ONLY", Some(ReadOnlyWrite)),
        ("UNKNOWN_TABLE", Some(RejectedQuery)),
        ("QUERY_WAS_CANCELLED", None),
    ] {
        let mut point =
            ClickHouseObservation::Failure(ClickHouseFailure { exception_name: error.into(), ..original.clone() });
        assert_eq!(point.incident(), expected, "{error}");
        let own_work = expected.map_or(ItsOwnWork::No, |incident| incident.declared().words.own_work);
        assert_eq!(own_work, ItsOwnWork::No, "{error}: it only met this");
        point.redact_for_sharing(&mut Default::default()).unwrap();
        assert_eq!(point.incident(), expected, "{error}");
        let ClickHouseObservation::Failure(row) = point else { unreachable!() };
        let visible = if expected == Some(RejectedQuery) { culprit_model::REDACTED_PLACEHOLDER } else { error };
        assert_eq!(row.exception_name, visible);
    }
}

#[test]
fn a_replica_queue_needs_native_delay_or_a_positive_fault_to_raise_an_incident() {
    let mut replica = ClickHouseReplica {
        node: "n".into(),
        database: "d".into(),
        table: "events".into(),
        replica_name: "r".into(),
        is_readonly: 0,
        is_session_expired: 0,
        queue_size: 10,
        oldest_seconds: 0,
        absolute_delay: 0,
        read_seconds: 0,
        readonly_start_seconds: None,
    };
    let classify = |row: &ClickHouseReplica| ClickHouseObservation::Replica(row.clone()).incident();
    assert_eq!(classify(&replica), None);
    replica.absolute_delay = 300;
    assert_eq!(classify(&replica), Some(ClickHouseIncident::ReplicaDelay));
    replica.queue_size = 0;
    assert_eq!(classify(&replica), None);
    replica.is_readonly = 1;
    assert_eq!(classify(&replica), Some(ClickHouseIncident::ReplicaReadOnly));
    replica.is_session_expired = 1;
    assert_eq!(classify(&replica), Some(ClickHouseIncident::ReplicaSessionExpired));
}

#[test]
fn a_replica_that_takes_no_writes_has_that_trouble_also_when_it_is_behind() {
    let of = |is_readonly, is_session_expired| {
        let row = ClickHouseReplica {
            node: "n".into(),
            database: "d".into(),
            table: "events".into(),
            replica_name: "r".into(),
            is_readonly,
            is_session_expired,
            queue_size: 10,
            oldest_seconds: 0,
            absolute_delay: 900,
            read_seconds: 0,
            readonly_start_seconds: None,
        };
        ClickHouseObservation::Replica(row).incident().unwrap()
    };
    assert_eq!(of(0, 0), ClickHouseIncident::ReplicaDelay);
    assert_eq!(of(1, 0), ClickHouseIncident::ReplicaReadOnly);
    assert_eq!([of(0, 1), of(1, 1)], [ClickHouseIncident::ReplicaSessionExpired; 2]);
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

/// After a restart of Keeper each replica is read-only for a moment.
#[test]
fn a_replica_that_takes_no_writes_opens_an_incident_after_five_minutes() {
    let opens = |lasts: Option<u64>, is_session_expired, (queue_size, absolute_delay)| {
        let point = ClickHouseObservation::Replica(ClickHouseReplica {
            node: "n".into(),
            database: "d".into(),
            table: "events".into(),
            replica_name: "r".into(),
            is_readonly: 1,
            is_session_expired,
            queue_size,
            oldest_seconds: 0,
            absolute_delay,
            read_seconds: 10_000,
            readonly_start_seconds: lasts.map(|lasts| 10_000 - lasts),
        });
        point.incident().unwrap().declared().limit.is_reached_by(&point.incident_extent())
    };
    for is_session_expired in [0, 1] {
        assert!(!opens(Some(299), is_session_expired, (4, 900)));
        assert!(opens(Some(300), is_session_expired, (0, 0)));
        // An older server doesn't say for how long.
        assert!(!opens(None, is_session_expired, (0, 900)));
        assert!(!opens(None, is_session_expired, (4, 299)));
        assert!(opens(None, is_session_expired, (4, 300)));
    }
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
fn partial_cpu_coverage_does_not_report_a_family_total() {
    let work = ClickHouseQueryResources { cpu_samples: 1, total_cpu_us: 2500, ..Default::default() };
    assert_eq!(work.cpu_ms(2), None);
    assert_eq!(work.cpu_ms(1), Some(2.5));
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
}

#[test]
fn pressure_requires_material_native_work_and_preserves_the_exact_execution_and_wait_mode() {
    use ClickHouseIncident as Incident;
    use ClickHousePressureEvent as Event;
    let failure = failed_insert();
    let request = failure.request();
    let target = database(&request);
    let mut subjects = std::collections::BTreeSet::new();
    let cases = [
        (Event::ExternalAggregationCompressedBytes, Incident::ExternalAggregation, 64 << 20),
        (Event::ExternalSortCompressedBytes, Incident::ExternalSort, 64 << 20),
        (Event::ExternalJoinCompressedBytes, Incident::ExternalJoin, 64 << 20),
        (Event::ExternalDistinctCompressedBytes, Incident::ExternalDistinct, 64 << 20),
        (Event::ExternalSetCompressedBytes, Incident::ExternalSet, 64 << 20),
        (Event::ExternalPackedPartWriterCompressedBytes, Incident::PackedPartWriterSpill, 64 << 20),
        (Event::MemoryOvercommitWaitTimeMicroseconds, Incident::MemoryOvercommitWait, 1_000_000),
        (Event::ConcurrencyControlWaitMicroseconds, Incident::CpuSlotWait, 1_000_000),
        (Event::GlobalThreadPoolJobWaitTimeMicroseconds, Incident::WorkerQueueWait, 1_000_000),
        (Event::GlobalThreadPoolLockWaitMicroseconds, Incident::ThreadPoolLockWait, 1_000_000),
        (Event::RWLockReadersWaitMilliseconds, Incident::ReadWriteLockWait, 1000),
        (Event::RWLockWritersWaitMilliseconds, Incident::ReadWriteLockWait, 1000),
    ];
    assert_eq!(cases.len(), Event::ALL.len());
    for (event, incident, value) in cases {
        assert_eq!(serde_json::to_value(event).unwrap(), event.native_name());
        let row = ClickHouseExecutionPressure {
            request: request.clone(),
            family: "42".into(),
            query_duration_ms: 1000,
            event,
            value,
        };
        let point = ClickHouseObservation::ExecutionPressure(row.clone());
        assert_eq!(point.incident(), Some(incident));
        let expected = if value == 64 << 20 { ItsOwnWork::Yes } else { ItsOwnWork::No };
        assert_eq!(incident.declared().words.own_work, expected, "{event:?}: what it wrote, or how it waited");
        assert!(incident.has_execution_lookup());
        let lookup = point.execution_lookup(&target).unwrap();
        assert_eq!(lookup.request, request);
        assert!(lookup.table.is_none());
        assert!(subjects.insert(point.incident_subject().unwrap()));
        assert!(point.summary().contains(event.native_name()));
        for below in [
            ClickHouseExecutionPressure { value: value - 1, ..row.clone() },
            ClickHouseExecutionPressure { query_duration_ms: 999, ..row.clone() },
        ] {
            assert_eq!(ClickHouseObservation::ExecutionPressure(below).incident(), None);
        }
        let mut next = row;
        next.request.query_id.push_str("-next");
        let next = ClickHouseObservation::ExecutionPressure(next);
        assert_eq!(next.incident_subject(), point.incident_subject());
        assert_ne!(next.identity(), point.identity());
    }
}

fn database(request: &ClickHouseRequestIdentity) -> DatabaseIdentity {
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

/// A text whose checksum belongs to another one.
fn exchanged_text() -> DefinitionPayload {
    let text = |sql| {
        serde_json::to_value(DefinitionPayload::sql_with_grammar(sql, culprit_clickhouse_portable::PROFILE.grammar()))
            .unwrap()
    };
    let mut exchanged = text("SELECT 1");
    exchanged["sha256"] = text("SELECT a FROM b")["sha256"].clone();
    serde_json::from_value(exchanged).unwrap()
}

/// A new name is cut, so only a stored one can be longer.
fn too_long_a_name() -> ActivityClient {
    serde_json::from_value(serde_json::json!({ "user": "a".repeat(ClientName::MOST_BYTES + 1) })).unwrap()
}

#[test]
fn a_statement_at_work_with_one_wrong_part_is_refused_whichever_it_is() {
    let ClickHouseObservation::NodeStatement(row) = node_statement(1, "etl", [40, 2], [40, 2]) else { unreachable!() };
    assert!(row.is_valid(), "it had all of the work");
    let wrong: [fn(&mut ClickHouseNodeStatement); 9] = [
        |row| row.family = "no number".into(),
        |row| row.client = too_long_a_name(),
        |row| row.sample = exchanged_text(),
        |row| row.from_us = 0,
        |row| row.until_us = row.from_us - 1,
        |row| row.runs = 0,
        |row| row.work.threads_ms += 1,
        |row| row.work.new_parts += 1,
        |row| row.of_all = ClickHouseNodeWork::default(),
    ];
    for (number, spoil) in wrong.into_iter().enumerate() {
        let mut row = row.clone();
        spoil(&mut row);
        assert!(!row.is_valid(), "wrong part {number}");
    }
}

#[test]
fn a_statement_at_work_ended_in_the_five_minutes_before_the_look_or_while_it_was_taken() {
    let ClickHouseObservation::NodeStatement(row) = node_statement(1, "etl", [40, 2], [40, 2]) else { unreachable!() };
    let (from, until) = ("2026-01-02T03:04:00Z", "2026-01-02T03:04:02Z");
    let from_us = culprit_model::parse_utc_instant(from).unwrap().timestamp_micros();
    let fits = |after_us: i64| {
        ClickHouseNodeStatement { until_us: from_us + after_us, ..row.clone() }.fits_capture(from, until)
    };
    let five_minutes = 5 * 60 * 1_000_000;
    assert_eq!([-five_minutes, 0, 2_000_000].map(fits), [true; 3]);
    assert_eq!([-five_minutes - 1, 2_000_001].map(fits), [false; 2]);
}

#[test]
fn a_task_names_the_replica_that_it_comes_from_if_it_has_one() {
    // As a reader gets it: whatever isn't a name is hidden.
    let said = |source| {
        let mut message = task_of(100, source).summary_message();
        culprit_model::redact::redact_message_values(&mut message, &|_| "hidden".to_owned());
        message.render()
    };
    assert!(said(Some("r2")).ends_with("The task comes from replica r2."), "{}", said(Some("r2")));
    for none in [None, Some("")] {
        assert!(said(none).starts_with("Node node recorded this condition for"), "{}", said(none));
    }
}

#[test]
fn a_stop_with_one_wrong_part_is_refused_whichever_it_is() {
    let ClickHouseObservation::SendingStop(row) = sending_stop("events", "ops") else { unreachable!() };
    assert!(row.is_valid());
    assert!(ClickHouseSendingStop { query_id: None, ..row.clone() }.is_valid(), "it still says who it was");
    let wrong: [fn(&mut ClickHouseSendingStop); 8] = [
        |row| row.query_id = Some(String::new()),
        |row| row.node.clear(),
        |row| row.started_us = 0,
        |row| row.ended_us = row.started_us - 1,
        |row| row.table.clear(),
        |row| row.family = "no number".into(),
        |row| row.client = too_long_a_name(),
        |row| row.sample = exchanged_text(),
    ];
    for (number, spoil) in wrong.into_iter().enumerate() {
        let mut row = row.clone();
        spoil(&mut row);
        assert!(!row.is_valid(), "wrong part {number}");
    }
}

fn finished_run(failure: &ClickHouseFailure) -> ClickHouseExecution {
    ClickHouseExecution {
        focus: failure.request(),
        tables: vec!["private.events_db.events".into(), "unrelated_db.checkout".into()],
        endpoint: Some("private_endpoint".into()),
        family: failure.family.clone(),
        client: Some(ActivityClient {
            user: Some("shop".into()),
            application: Some("checkout password=hunter2".into()),
            host: None,
        }),
        statement: Some(DefinitionPayload::for_native_display("SELECT * FROM checkout WHERE id = 41".into())),
        outcome: "QueryFinish".into(),
        exception_code: 0,
        query_duration_ms: 500,
        read_rows: 13,
        read_bytes: 4096,
        written_rows: 0,
        written_bytes: 0,
        memory_usage: 512,
        profile: Default::default(),
    }
}

#[test]
fn a_run_with_one_wrong_part_is_refused_whichever_it_is() {
    let run = finished_run(&failed_insert());
    assert!(run.is_valid());
    let wrong: [fn(&mut ClickHouseExecution); 5] = [
        |run| run.tables = vec![String::new()],
        |run| run.endpoint = Some("no label".into()),
        |run| run.family = "no number".into(),
        |run| run.outcome = "QueryStart".into(),
        |run| run.exception_code = 252,
    ];
    for (number, spoil) in wrong.into_iter().enumerate() {
        let mut run = run.clone();
        spoil(&mut run);
        assert!(!run.is_valid(), "wrong part {number}");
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

fn async_insert(status: &str, table: &str) -> ClickHouseObservation {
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
fn shared_async_outcomes_keep_the_state_that_the_server_reports() {
    for (status, failed) in [("Ok", false), ("ParsingError", true), ("FlushError", true), ("NewStatus", false)] {
        let mut point = async_insert(status, "orders");
        let incident = failed.then_some(ClickHouseIncident::AsyncInsertFailure);
        assert_eq!(point.incident(), incident);
        point.redact_for_sharing(&mut Default::default()).unwrap();
        assert_eq!(point.incident(), incident);
        let ClickHouseObservation::AsyncInsert(row) = &point else { unreachable!() };
        assert_eq!(row.status, status);
        assert_eq!(row.bytes, 42);
        let shared = point.clone();
        point.redact_for_sharing(&mut Default::default()).unwrap();
        assert_eq!(point, shared);
    }
}

#[test]
fn a_shared_part_keeps_its_state_and_hides_the_values_in_its_name() {
    use culprit_model::redact::HiddenValues;
    let retention = ClickHouseObservation::PartRetention(ClickHousePartRetention {
        node: "node".into(),
        database: "shop".into(),
        table: "events".into(),
        part_name: "customer-804512_1_1_0".into(),
        bytes_on_disk: 83,
        attempted_s: 2,
        observed_us: 4_000_000,
        removal_state: "NewState".into(),
    });
    let event = ClickHouseObservation::PartEvent(ClickHousePartEvent {
        node: "node".into(),
        database: "shop".into(),
        table: "events".into(),
        partition_id: "customer-804512".into(),
        part_name: "customer-804512_1_1_0".into(),
        query_id: "request".into(),
        event: "NewState".into(),
        occurred_us: 4_000_000,
        duration_ms: 20,
        rows: 5,
        size_in_bytes: 83,
        error: 0,
    });
    let share = |hidden: &mut HiddenValues| {
        [&retention, &event].map(|point| {
            let mut point = (*point).clone();
            point.redact_for_sharing(hidden).unwrap();
            point
        })
    };
    let shared = share(&mut HiddenValues::default());
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(!wire.contains("804512"), "{wire}");
    assert_eq!(wire.matches("NewState").count(), 2, "{wire}");
    // The same part has the same label in both rows, so a reader still sees that they belong together.
    assert_eq!(wire.matches("[part]#1").count(), 2, "{wire}");
    assert_eq!(wire.matches("[partition]#2").count(), 1, "{wire}");
    // A report that is shared again stays as it is.
    let mut again = shared.clone();
    let mut hidden = HiddenValues::default();
    for point in &mut again {
        point.redact_for_sharing(&mut hidden).unwrap();
    }
    assert_eq!(again, shared);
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
fn worth_an_incident(row: &ClickHouseObservation, times: usize) -> bool {
    let all = std::iter::repeat_n(row.incident_extent(), times).reduce(Extent::and).unwrap();
    row.incident().expect("it is a trouble").declared().limit.is_reached_by(&all)
}

#[test]
fn a_failed_query_counts_by_how_often_its_kind_ran() {
    let failed = |exception_name: &str, counted: Option<(u64, u64)>| {
        let counted = counted.map(|(failures, runs)| ClickHouseCountedFailures { failures, runs });
        let exception_name = exception_name.into();
        ClickHouseObservation::Failure(ClickHouseFailure { exception_name, counted, ..failed_insert() })
    };
    let always = Some((12_801, 12_801));
    for (counted, rows, expected) in [
        (Some((4, 4)), 4, false),
        (Some((5, 5)), 1, true),
        (Some((5, 500)), 5, true),
        (Some((5, 501)), 5, false),
        (always, 1, true),
        (always, 128, true),
        (Some((4, 4)), 128, false),
        (None, 500, false),
    ] {
        assert_eq!(worth_an_incident(&failed("TOO_MANY_PARTS", counted), rows), expected, "{rows} rows of {counted:?}");
    }
    assert!(worth_an_incident(&failed("NOT_ENOUGH_SPACE", Some((1, 9_000))), 1), "a full disk counts once");
}

#[test]
fn a_failed_query_says_how_often_its_statement_failed_and_no_count_is_impossible() {
    let failed = |failures, runs| {
        let counted = Some(ClickHouseCountedFailures { failures, runs });
        ClickHouseObservation::Failure(ClickHouseFailure { counted, ..failed_insert() })
    };
    let summary = failed(320, 12_801).summary();
    assert!(
        summary.ends_with("In the time that was read, the statement failed this way in 320 of its 12,801 runs."),
        "{summary}"
    );
    for (failures, runs, possible) in [(1, 1, true), (0, 5, false), (6, 5, false)] {
        assert_eq!(failed(failures, runs).is_valid(), possible, "{failures} of {runs}");
    }
}

#[test]
fn a_mutation_that_the_server_tries_again_counts_only_if_it_still_fails_later() {
    for (failed_after, expected) in [(299, false), (300, true)] {
        let created_seconds = 1_799_880_000;
        let row = ClickHouseObservation::Mutation(ClickHouseMutation {
            node: "node".into(),
            database: "demo".into(),
            table: "events".into(),
            mutation_id: "mutation_7.txt".into(),
            created_seconds,
            parts_to_do: 1,
            latest_failed_part: "all_1_1_0".into(),
            last_failure_seconds: created_seconds + failed_after,
        });
        assert_eq!(worth_an_incident(&row, 1), expected, "{failed_after} s");
    }
}

/// A slower statement that ran 5 times a minute before and since, in two windows of so many minutes.
fn slower(minutes: i64, more_ms: u64) -> ClickHouseDistributedRegression {
    let (until_us, window_us) = (1_799_880_000_000_000, minutes * 60_000_000);
    let runs = 5 * minutes as u64;
    ClickHouseDistributedRegression {
        node: "node".into(),
        database: "demo".into(),
        family: "42".into(),
        from_us: until_us - 2 * window_us,
        boundary_us: until_us - window_us,
        until_us,
        earlier_runs: runs,
        recent_runs: runs,
        earlier_ms: runs * 1_000,
        recent_ms: runs * (1_000 + more_ms),
        earlier_rows: runs * 500,
        recent_rows: runs * 500,
        example: ("slow".into(), until_us - 10_000_000, until_us - 5_000_000),
        earlier_example: None,
    }
}

#[test]
fn a_slower_query_did_the_work_itself_only_if_its_servers_read_that_many_rows_more() {
    let named = |more_rows: u64| {
        let row = slower(15, 2_000);
        let recent_rows = row.recent_rows * more_rows;
        let row = ClickHouseObservation::DistributedRegression(ClickHouseDistributedRegression { recent_rows, ..row });
        named_by(ClickHouseIncident::DistributedQueryRegression.declared().names, &row)
    };
    // Each run takes three times as long.
    assert_eq!(named(3), [Named::Statement(StatementPart::DidTheWork)]);
    assert_eq!(named(1), [], "one of the servers can have been slow");
}

#[test]
fn a_slow_view_is_named_only_if_it_computed_for_at_least_half_of_its_time() {
    let named = |cpu_us: Option<u64>| {
        let row = ClickHouseObservation::ViewEvent(ClickHouseViewEvent {
            node: "node".into(),
            database: "demo".into(),
            view_name: "demo.totals".into(),
            view_target: "demo.sums".into(),
            initial_query_id: "write".into(),
            ended_us: 1_799_880_000_500_000,
            view_duration_ms: 4_000,
            outcome: "QueryFinish".into(),
            exception_code: 0,
            read_rows: 1,
            written_rows: 1,
            cpu_us,
        });
        assert_eq!(row.incident(), Some(ClickHouseIncident::SlowMaterializedView));
        named_by(ClickHouseIncident::SlowMaterializedView.declared().names, &row)
    };
    let view = NamedPart {
        kind: DerivedPartKind::Maintenance,
        shown_by: PartEvidence::EngineReported,
        name: PartName::new("demo.totals").on("demo.sums"),
    };
    assert_eq!(named(Some(2_000_000)), [Named::Part(view)]);
    for slept in [Some(1_999_000), Some(0), None] {
        assert_eq!(named(slept), [], "{slept:?}");
    }
}

#[test]
fn a_shorter_comparison_is_valid_and_needs_as_much_more_time_as_the_usual_one() {
    let [usual, short] = [15, 1].map(|minutes| slower(minutes, 2_000));
    assert!(usual.is_valid() && short.is_valid());
    assert!(!slower(16, 2_000).is_valid(), "no read looks back that far");
    let uneven = ClickHouseDistributedRegression { from_us: short.from_us - 1, ..slower(1, 2_000) };
    assert!(!uneven.is_valid(), "the two windows have to be equal");
    // Each run needs two seconds more in both. That is 150 seconds in a quarter of an hour, and 10 in one minute.
    let lasts = |row: &ClickHouseDistributedRegression| row.more_time().lasts.unwrap().as_secs();
    assert_eq!((lasts(&usual), lasts(&short)), (600, 40));
    let words = ClickHouseObservation::DistributedRegression(short).summary();
    assert!(words.contains(&culprit_model::format::duration(60_000.0)), "{words}");
}
