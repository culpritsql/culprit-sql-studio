use super::{
    CollectionDescription, DiagnosticOriginalCondition, SnapshotDataset, SourceObservation, StateSnapshotDescription,
    TelemetryRecord, validation::point_fits,
};
use chrono::{DateTime, Utc};
use culprit_clickhouse_knowledge::evidence::{CLICKHOUSE_PART_RETENTION_SOURCE, CLICKHOUSE_WORKER_POOL_SOURCE};
use culprit_clickhouse_knowledge::{
    evidence::{
        CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE, ClickHouseAsyncInsert, ClickHouseExecutionPressure,
        ClickHouseFailure, ClickHouseIncident, ClickHouseInsertFailures, ClickHouseInvestigation, ClickHouseNodeMinute,
        ClickHouseNodePressure, ClickHouseObservation, ClickHousePartEvent, ClickHousePartRetention,
        ClickHousePressureEvent, ClickHouseQueryResources, ClickHouseReplica, ClickHouseWorkerPoolMinute,
        ClickHouseWorkerPoolWindow, ClickhouseFact,
    },
    health::original::ClickHouseOriginalCondition,
};
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    time::SourceContinuity,
};
use culprit_protocol::{CollectionTarget, SourcePartition};

#[test]
fn original_condition_keeps_the_canonical_diagnostic_wire_and_owner() {
    let subject = "a".repeat(64);
    let condition = DiagnosticOriginalCondition::ClickHouse(ClickHouseOriginalCondition {
        incident: ClickHouseIncident::PartsLimit,
        subject: Some(subject.clone()),
    });
    let expected = format!(r#"{{"kind":"click-house","incident":"parts-limit","subject":"{subject}"}}"#);
    assert_eq!(serde_json::to_string(&condition).unwrap(), expected);
    assert_eq!(serde_json::from_str::<DiagnosticOriginalCondition>(&expected).unwrap(), condition);
    let malformed = expected.replace(r#""subject""#, r#""foreign_field""#);
    assert!(serde_json::from_str::<DiagnosticOriginalCondition>(&malformed).is_err());
    use culprit_model::engine_owners::{OwnerVisitor, OwnerWalkError};
    assert_eq!(
        OwnerVisitor::walk(&condition, &mut |id| *id == culprit_portable_roster::engine_ids::CLICKHOUSE),
        Ok(())
    );
    assert_eq!(OwnerVisitor::walk(&condition, &mut |_| false), Err(OwnerWalkError::Refused));
}

fn failed_insert() -> ClickHouseFailure {
    let snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/clickhouse-demo.json")).unwrap();
    crate::facts::clickhouse::observations(&snapshot)
        .find_map(|point| match point {
            ClickHouseObservation::Failure(failure) if failure.exception_name == "TOO_MANY_PARTS" => {
                Some(failure.clone())
            }
            _ => None,
        })
        .unwrap()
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
        let point =
            ClickHouseObservation::Failure(ClickHouseFailure { exception_name: error.into(), ..original.clone() });
        assert_eq!(point.incident(), expected, "{error}");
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

/// The request that failed and the capture that looked for the parts of the table it named.
fn investigation(failure: &ClickHouseFailure) -> (ClickHouseInvestigation, CollectionDescription) {
    let mut target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::CLICKHOUSE,
        &failure.database,
        "test.example",
        8443,
        Some(failure.node.clone()),
    );
    target.incarnation = Some("dc394046-b438-420d-bf2d-dece80b81270".into());
    let scope = ClickHouseInvestigation {
        target: target.clone(),
        request: failure.request(),
        table: Some("events".into()),
        earlier_request: None,
    };
    let ended = chrono::DateTime::from_timestamp_micros(failure.ended_us).unwrap();
    let window = StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        observed_from: ended.to_rfc3339(),
        observed_until: (ended + chrono::TimeDelta::seconds(1)).to_rfc3339(),
        records: 2,
        sources: vec![
            StateSourceCoverage::collected("system.part_log".into(), 1),
            StateSourceCoverage::collected(CLICKHOUSE_PART_RETENTION_SOURCE.into(), 1),
        ],
    };
    let source = CollectionDescription {
        target: CollectionTarget::Database(target),
        partition: SourcePartition::Target,
        source: CLICKHOUSE_OPERATIONAL_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: super::operational_observation(window, Some(&scope)),
    };
    (scope, source)
}

#[test]
fn a_focused_receipt_accepts_only_its_request_and_its_named_table_and_time() {
    let failure = failed_insert();
    let (scope, mut source) = investigation(&failure);
    let window = source.observation.snapshot().unwrap().clone();
    let focus_key = scope.key().unwrap();
    let selected = super::investigation_selection(scope.clone());
    assert_eq!(super::investigation_focus(&selected), Some(&scope));
    let unrestricted = super::CollectionSelection::plain_snapshot(SnapshotDataset::Operational);
    assert_eq!(super::investigation_focus(&unrestricted), None);
    assert_eq!(
        crate::telemetry::publication::observation(&source).unwrap(),
        serde_json::json!({
            "kind": "click-house-investigation",
            "data": { "snapshot": &window, "focus_key": focus_key },
        }),
    );
    assert!(source.partition_is_consistent());
    let mut changed = source.clone();
    changed.source = CLICKHOUSE_NODE_SOURCE.into();
    assert!(!changed.partition_is_consistent());
    let mut changed = source.clone();
    let CollectionTarget::Database(database) = &mut changed.target else { unreachable!() };
    database.incarnation = Some("different-generation".into());
    assert!(!changed.partition_is_consistent());
    let event = ClickHousePartEvent {
        node: failure.node.clone(),
        database: failure.database.clone(),
        table: "events".into(),
        partition_id: "p".into(),
        part_name: "p_1_1".into(),
        query_id: "another-request".into(),
        event: "NewPart".into(),
        occurred_us: failure.ended_us,
        duration_ms: 0,
        rows: 4,
        size_in_bytes: 100,
        error: 0,
    };
    let fits = |row, source: &CollectionDescription| {
        let point = ClickhouseFact::Observation(Box::new(ClickHouseObservation::PartEvent(row)));
        crate::facts::EngineFact::from(point).fits_unscoped_operational_source(source)
    };
    assert!(fits(event.clone(), &source));
    assert!(!fits(ClickHousePartEvent { table: "other".into(), ..event.clone() }, &source));
    assert!(!fits(ClickHousePartEvent { occurred_us: event.occurred_us + 1, ..event.clone() }, &source));
    let captured_us = chrono::DateTime::parse_from_rfc3339(&window.observed_until).unwrap().timestamp_micros();
    let part = ClickHousePartRetention {
        node: failure.node.clone(),
        database: failure.database.clone(),
        table: "events".into(),
        part_name: "p_1".into(),
        bytes_on_disk: 500,
        attempted_s: (captured_us / 1_000_000 - 1) as u32,
        observed_us: captured_us,
        removal_state: "Part ownership is not unique".into(),
    };
    let captured = |p, source: &CollectionDescription| {
        let row = ClickHouseObservation::PartRetention(p);
        row.is_valid() && point_fits(&row, source)
    };
    assert!(captured(part.clone(), &source));
    assert!(!captured(ClickHousePartRetention { table: "other".into(), ..part.clone() }, &source));
    assert!(!captured(ClickHousePartRetention { observed_us: captured_us + 1, ..part.clone() }, &source));
    assert!(!captured(ClickHousePartRetention { attempted_s: 0, ..part.clone() }, &source));
    assert!(!point_fits(&ClickHouseObservation::Failure(failure), &source));
    source.observation = SourceObservation::plain_snapshot(window);
    assert!(!fits(event, &source));
    assert!(!captured(part, &source));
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
fn node_warnings_require_consecutive_minutes_on_one_running_node_and_cannot_grade_a_database() {
    let observed = 1_735_690_200;
    let first = observed - 300;
    let sample = |i: i64| {
        ClickHouseObservation::NodeMinute(ClickHouseNodeMinute {
            node: "node-a".into(),
            database: "db".into(),
            minute: first + 60 * i,
            quota_cpu_fraction: Some(0.91),
            host_cpu_fraction: None,
            resident_bytes: None,
            cgroup_headroom_bytes: Some(4.),
            host_available_bytes: None,
            replica_queue: Some(500.),
            queued_merges: Some(8. + i as f64 * 2.),
            cgroup_memory_limit_bytes: Some(100.),
        })
    };
    let rows: Vec<_> = (0..5).rev().map(sample).collect();
    let warnings = ClickHouseNodePressure::latest(&rows, observed, 600);
    assert_eq!(warnings.len(), 3);
    assert!(ClickHouseNodePressure::latest(&rows[1..], observed, 600).is_empty());
    assert!(ClickHouseNodePressure::latest(&rows, observed, 200).is_empty());
    let mut interrupted = rows.clone();
    let ClickHouseObservation::NodeMinute(row) = &mut interrupted[2] else { panic!() };
    row.quota_cpu_fraction = None;
    row.cgroup_memory_limit_bytes = None;
    row.queued_merges = Some(1.);
    assert!(ClickHouseNodePressure::latest(&interrupted, observed, 600).is_empty());
    let node = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::CLICKHOUSE,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("clickhouse-server"),
        native: NativeIdentity::new("e49222eb-6ca6-4d56-b2d7-450133305c8a").qualified("node", "node-a"),
    };
    let at = DateTime::<Utc>::from_timestamp(observed, 0).unwrap().to_rfc3339();
    let mut source = CollectionDescription {
        target: CollectionTarget::Shared(node.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(node), epoch: Some("boot".into()) },
        source: CLICKHOUSE_NODE_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: at.clone(),
            observed_until: at,
            records: 3,
            sources: vec![StateSourceCoverage::collected("system.asynchronous_metric_log".into(), 3)],
        }),
    };
    let pool = ClickHouseObservation::WorkerPoolWindow(ClickHouseWorkerPoolWindow {
        node: "node-a".into(),
        until_minute: first + 300,
        minutes: (0..5)
            .map(|i| ClickHouseWorkerPoolMinute {
                minute: first + 60 * i,
                wait_us: 60_000_000,
                scheduled_jobs: 4800,
                intervals: 59,
            })
            .collect(),
    });
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation else {
        unreachable!()
    };
    header.sources.push(StateSourceCoverage::collected(CLICKHOUSE_WORKER_POOL_SOURCE.into(), 1));
    header.records += 1;
    for point in warnings.iter().chain([&pool]) {
        assert!(point.is_valid() && point_fits(point, &source));
        let record = TelemetryRecord::Operational(crate::Observation::sample(
            point.source_name(),
            point.identity().key().unwrap(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Clickhouse(
                culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(Box::new(point.clone())),
            )),
        ));
        assert!(
            matches!(DiagnosticOriginalCondition::from_record(&source,&record),Some(DiagnosticOriginalCondition::ClickHouse(ClickHouseOriginalCondition {incident,subject:Some(_)})) if incident.is_shared_node())
        );
    }
    assert_eq!(source.diagnostic_scope().unwrap().measurement_scope, culprit_model::MeasurementScope::Node);
    source.partition = SourcePartition::Target;
    assert!(warnings.iter().all(|point| !point_fits(point, &source)));
}

#[test]
fn pressure_requires_material_native_work_and_preserves_the_exact_execution_and_wait_mode() {
    use ClickHouseIncident as Incident;
    use ClickHousePressureEvent as Event;
    let failure = failed_insert();
    let request = failure.request();
    let mut target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::CLICKHOUSE,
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
fn an_investigation_keeps_its_own_request_from_the_selection_to_the_retained_range() {
    use super::{CollectionRequest, FocusedRecipeKind, RecipeSelector, TelemetryCollection};
    use crate::facts::EngineFact;
    use crate::telemetry::{DiagnosticPopulation, DiagnosticScope, DiagnosticSourceKind};
    use culprit_protocol::TelemetryRange;

    let failure = failed_insert();
    let (scope, source) = investigation(&failure);
    let request = |scope: &ClickHouseInvestigation| CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: super::investigation_selection(scope.clone()),
        budget: Default::default(),
    };
    request(&scope).validate().unwrap();
    source.matches_request(&request(&scope)).unwrap();
    let other = ClickHouseInvestigation { table: Some("orders".into()), ..scope.clone() };
    assert!(source.matches_request(&request(&other)).is_err(), "another table is another request");
    assert_eq!(source.observation.range().unwrap(), TelemetryRange::Focused { key: scope.key().unwrap() });
    assert!(RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution).matches(&request(&scope)));

    let selected = EngineFact::from(super::investigation_scope(scope.clone()));
    assert!(selected.is_recorded_execution_selection(SnapshotDataset::Operational));
    assert!(!selected.is_recorded_execution_selection(SnapshotDataset::Settings));
    let mut diagnostic = DiagnosticScope {
        target: source.target.clone(),
        partition: SourcePartition::Target,
        source: CLICKHOUSE_OPERATIONAL_SOURCE.into(),
        population: DiagnosticPopulation::Source {
            source: DiagnosticSourceKind::ClickHouseOperational,
            range: TelemetryRange::Current,
        },
        measurement_scope: culprit_model::MeasurementScope::Database,
        native_epoch: None,
    };
    assert!(selected.matches_recorded_execution_scope(SnapshotDataset::Operational, &diagnostic));
    let CollectionTarget::Database(database) = &mut diagnostic.target else { unreachable!() };
    database.incarnation = Some("different-generation".into());
    assert!(!selected.matches_recorded_execution_scope(SnapshotDataset::Operational, &diagnostic));

    let mut mislabelled = source.observation.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut mislabelled else { unreachable!() };
    snapshot.dataset = SnapshotDataset::Settings;
    assert_eq!(mislabelled.collection(), TelemetryCollection::Snapshot(SnapshotDataset::Operational));
    assert!(!mislabelled.covers_request());
}
