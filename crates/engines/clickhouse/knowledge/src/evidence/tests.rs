use super::*;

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
fn private_failure_details_are_withheld_while_typed_measurements_survive() {
    let mut row = failed_insert();
    row.exception_name = "PRIVATE_CLICKHOUSE_DETAIL".into();
    let mut message = row.summary_message();
    let original = message.render();
    for detail in [&row.exception_name, &row.node, &row.query_id, &row.database] {
        assert!(original.contains(detail));
    }
    culprit_model::redact::redact_recorded_message(&mut message, &str::to_owned);
    let withheld = culprit_model::REDACTED_PLACEHOLDER;
    let expected = original
        .replace(&row.exception_name, withheld)
        .replace(&row.node, withheld)
        .replace(&row.query_id, withheld)
        .replace(&row.database, withheld);
    assert_eq!(message.render(), expected);
    assert_eq!(expected.matches(withheld).count(), 4);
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
        point.redact_for_sharing(&culprit_model::StampLookup::unstamped()).unwrap();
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
    let mut target = DatabaseIdentity::server(
        culprit_clickhouse_portable::ID,
        &request.database,
        "example.org",
        8443,
        Some(request.node.clone()),
    );
    target.incarnation = Some("test-incarnation".into());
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

#[test]
fn shared_execution_examples_and_views_do_not_expose_database_qualifiers() {
    use culprit_model::{REDACTED_PLACEHOLDER, StampLookup};
    let mut failure = failed_insert();
    failure.database = "private.events_db".into();
    failure.exception_name = "PRIVATE_ENGINE_DETAIL".into();
    let mut examples = ClickHouseQueryResources {
        examples: vec![ClickHouseExecution {
            focus: failure.request(),
            tables: vec!["private.events_db.events".into(), "unrelated_db.checkout".into()],
            endpoint: Some("private_endpoint".into()),
            family: failure.family.clone(),
            outcome: "QueryFinish".into(),
            exception_code: 0,
            query_duration_ms: 500,
            read_rows: 13,
            read_bytes: 4096,
            written_rows: 0,
            written_bytes: 0,
            memory_usage: 512,
            profile: Default::default(),
        }],
        ..Default::default()
    };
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
    });
    let mut failure = ClickHouseObservation::Failure(failure);
    assert!(view.is_valid());
    assert!(examples.examples[0].is_valid());
    for lookup in [StampLookup::unstamped(), StampLookup::shared()] {
        examples.redact_examples(&lookup);
        let example = &examples.examples[0];
        assert!(example.is_valid());
        assert_eq!(example.focus.database, REDACTED_PLACEHOLDER);
        assert_eq!(example.tables, [format!("{REDACTED_PLACEHOLDER}.events"), "….checkout".to_owned()]);
        assert_eq!(example.read_rows, 13);
        assert!(example.endpoint.is_none());
        view.redact_for_sharing(&lookup).unwrap();
        assert!(view.is_valid());
        let ClickHouseObservation::ViewEvent(row) = &view else { unreachable!() };
        assert_eq!(row.database, REDACTED_PLACEHOLDER);
        assert_eq!(row.view_name, format!("{REDACTED_PLACEHOLDER}.sales"));
        assert_eq!(row.view_target, "….totals");
        assert_eq!(row.written_rows, 8);
        failure.redact_for_sharing(&lookup).unwrap();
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
fn shared_async_outcomes_preserve_only_declared_failure_and_success_states() {
    use culprit_model::{REDACTED_PLACEHOLDER, StampLookup};
    for (status, failed) in [("Ok", false), ("ParsingError", true), ("FlushError", true), ("private_status", false)] {
        let mut point = async_insert(status, "orders");
        let incident = failed.then_some(ClickHouseIncident::AsyncInsertFailure);
        assert_eq!(point.incident(), incident);
        point.redact_for_sharing(&StampLookup::unstamped()).unwrap();
        assert_eq!(point.incident(), incident);
        let ClickHouseObservation::AsyncInsert(row) = &point else { unreachable!() };
        assert_eq!(row.status, if status == "private_status" { REDACTED_PLACEHOLDER } else { status });
        assert_eq!(row.bytes, 42);
        let shared = point.clone();
        point.redact_for_sharing(&StampLookup::shared()).unwrap();
        assert_eq!(point, shared);
    }
}

#[test]
fn native_part_states_share_the_identity_token_without_repeating_raw_text() {
    use culprit_model::{RedactionStamps, RedactionToken, SensitiveKind, StampLookup};
    let event = |name: &str| {
        ClickHouseObservation::PartEvent(ClickHousePartEvent {
            node: "node".into(),
            database: "shop".into(),
            table: "events".into(),
            partition_id: "partition".into(),
            part_name: "part".into(),
            query_id: "request".into(),
            event: name.into(),
            occurred_us: 4_000_000,
            duration_ms: 20,
            rows: 5,
            size_in_bytes: 83,
            error: 0,
        })
    };
    let retention = ClickHouseObservation::PartRetention(ClickHousePartRetention {
        node: "node".into(),
        database: "shop".into(),
        table: "events".into(),
        part_name: "part".into(),
        bytes_on_disk: 83,
        attempted_s: 2,
        observed_us: 4_000_000,
        removal_state: "PRIVATE_STATE".into(),
    });
    let token = RedactionToken::parse(&format!("redacted-{}", "3".repeat(64))).unwrap();
    for mut point in [retention, event("PRIVATE_STATE"), async_insert("PRIVATE_STATE", "events")] {
        let mut entries = std::collections::BTreeMap::new();
        point.visit_sensitive(&mut |kind, value| {
            if kind == SensitiveKind::NativeState {
                entries.insert((kind, value.to_owned()), token.clone());
            }
        });
        assert_eq!(entries.len(), 1);
        let stamps = RedactionStamps::from_entries(entries);
        point.redact_for_sharing(&stamps.lookup()).unwrap();
        let wire = serde_json::to_string(&point).unwrap();
        assert!(!wire.contains("PRIVATE_STATE"));
        assert!(wire.contains(token.as_str()));
        let shared = point.clone();
        point.redact_for_sharing(&StampLookup::shared()).unwrap();
        assert_eq!(point, shared);
    }
    for kind in ["NewPart", "MergeParts"] {
        let mut known = event(kind);
        known.redact_for_sharing(&StampLookup::unstamped()).unwrap();
        assert_eq!(known.identity().qualifiers["event"], kind);
    }
}

#[test]
fn decoded_clickhouse_tables_keep_one_component_and_refuse_invalid_names_before_projection() {
    use culprit_model::StampLookup;
    let request = failed_insert().request();
    let mut target = DatabaseIdentity::server(
        culprit_clickhouse_portable::ID,
        &request.database,
        "example.org",
        8443,
        Some(request.node.clone()),
    );
    target.incarnation = Some("test-incarnation".into());
    let scope = |table: &str| ClickhouseFact::ClickHouseInvestigationScope {
        focus: Box::new(ClickHouseInvestigation {
            target: target.clone(),
            request: request.clone(),
            table: Some(table.into()),
            earlier_request: None,
        }),
    };
    let table = "year.2026 events";
    let mut point = async_insert("FlushError", table);
    let lookup = StampLookup::unstamped();
    point.redact_for_sharing(&lookup).unwrap();
    assert_eq!(point.identity().qualifiers["table"], table);
    let label = culprit_clickhouse_portable::PROFILE.grammar.quote_strict(table).unwrap();
    assert!(point.summary().contains(&label));
    let mut approved = scope(table);
    approved.redact_snapshot_observation(&lookup).unwrap();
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
        assert!(point.redact_for_sharing(&lookup).is_err());
        assert!(scope(name).redact_snapshot_observation(&lookup).is_err());
    }
}
