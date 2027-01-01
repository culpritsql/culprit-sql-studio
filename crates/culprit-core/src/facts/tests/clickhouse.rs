//! What Core does with a capture of ClickHouse.
use crate::telemetry::{
    CollectionDescription, CollectionRequest, CollectionSelection, DiagnosticOriginalCondition, DiagnosticPopulation,
    DiagnosticScope, DiagnosticSourceKind, EngineCondition, EngineConditionSource, FocusedRecipeKind, RecipeSelector,
    RecordedExecutionFocus, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryCollection,
    TelemetryRecord,
};
use chrono::{DateTime, Utc};
use culprit_clickhouse_knowledge::evidence::{
    CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE, ClickHouseFailure, ClickHouseIncident,
    ClickHouseInvestigation, ClickHouseNodeMinute, ClickHouseNodePressure, ClickHouseObservation, ClickHousePartEvent,
    ClickHousePartRetention, ClickHouseWorkerPoolMinute, ClickHouseWorkerPoolWindow, ClickhouseFact,
};
use culprit_clickhouse_knowledge::health::original::ClickHouseOriginalCondition;
use culprit_clickhouse_knowledge::own_conditions::{ClickhouseCondition, ClickhouseConditionFamily};
use culprit_clickhouse_knowledge::reads::{DeclaredRead, part_retention::PartRetention, worker_pool::WorkerPool};
use culprit_model::{
    MeasurementScope,
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    time::SourceContinuity,
};
use culprit_protocol::{CollectionTarget, SourcePartition, diagnostic_revision::TroubleOf, own_rows::Lends};

fn capture_holds(point: ClickHouseObservation, source: &CollectionDescription) -> bool {
    crate::telemetry::capture_holds(ClickhouseFact::Observation(Box::new(point)).into(), source)
}

#[test]
fn original_condition_keeps_the_canonical_diagnostic_wire_and_owner() {
    let subject = "a".repeat(64);
    let condition = DiagnosticOriginalCondition::Engine(EngineCondition::Clickhouse(ClickhouseCondition::Recorded(
        ClickHouseOriginalCondition { incident: ClickHouseIncident::PartsLimit, subject: Some(subject.clone()) },
    )));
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
    let points = snapshot.observations.iter().filter_map(|row| Lends::<ClickhouseFact>::lend(row)?.observation());
    points
        .cloned()
        .find_map(|point| match point {
            ClickHouseObservation::Failure(failure) if failure.exception_name == "TOO_MANY_PARTS" => Some(failure),
            _ => None,
        })
        .unwrap()
}

#[test]
fn failure_rates_need_a_measured_population_beside_the_example() {
    use culprit_check_kit::incident_limit::Extent;
    use culprit_clickhouse_knowledge::evidence::ClickHouseCountedFailures;
    let extent = |counted| {
        let failure = ClickHouseFailure { counted, ..failed_insert() };
        let row = ClickHouseObservation::Failure(failure);
        crate::EngineFact::from(ClickhouseFact::Observation(Box::new(row))).incident_extent()
    };
    assert_eq!(extent(None), Extent::default());
    let counted = ClickHouseCountedFailures { failures: 7, runs: 32 };
    assert_eq!(extent(Some(counted)), Extent::failed(7, 32));
}

#[test]
fn a_shared_report_names_a_row_that_it_cannot_check_instead_of_showing_it() {
    use culprit_protocol::redact::FactShareDisposition;
    let share = |failure: ClickHouseFailure| {
        crate::EngineFact::from(ClickhouseFact::Observation(Box::new(ClickHouseObservation::Failure(failure))))
            .withdraw_for_sharing(&mut Default::default())
    };
    assert!(matches!(share(failed_insert()), FactShareDisposition::Keep));
    let without_code = ClickHouseFailure { exception_code: 0, ..failed_insert() };
    assert!(matches!(share(without_code), FactShareDisposition::DropAndRecordUnavailable { .. }));
}

/// What a request selects to read the record of this execution.
fn asks_for(scope: &ClickHouseInvestigation) -> ClickhouseFact {
    ClickhouseFact::ClickHouseInvestigationScope { focus: Box::new(scope.clone()) }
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
        mentioned: None,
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
            StateSourceCoverage::collected(PartRetention::READ.source.name.into(), 1),
        ],
    };
    let source = CollectionDescription {
        target: CollectionTarget::Database(target),
        partition: SourcePartition::Target,
        source: CLICKHOUSE_OPERATIONAL_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(window, asks_for(&scope)),
    };
    (scope, source)
}

#[test]
fn a_focused_receipt_accepts_only_its_request_and_its_named_table_and_time() {
    let failure = failed_insert();
    let (scope, mut source) = investigation(&failure);
    let window = source.observation.snapshot().unwrap().clone();
    assert!(source.observation.covers_request());
    let unrelated = StateSnapshotDescription { dataset: SnapshotDataset::Jobs, ..window.clone() };
    assert!(!SourceObservation::engine_snapshot(unrelated, asks_for(&scope)).covers_request());
    let focus_key = scope.key().unwrap();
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
    let fits = |row, source: &CollectionDescription| capture_holds(ClickHouseObservation::PartEvent(row), source);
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
        row.is_valid() && capture_holds(row, source)
    };
    assert!(captured(part.clone(), &source));
    assert!(!captured(ClickHousePartRetention { table: "other".into(), ..part.clone() }, &source));
    assert!(!captured(ClickHousePartRetention { observed_us: captured_us + 1, ..part.clone() }, &source));
    assert!(!captured(ClickHousePartRetention { attempted_s: 0, ..part.clone() }, &source));
    assert!(!capture_holds(ClickHouseObservation::Failure(failure), &source));
    source.observation = SourceObservation::plain_snapshot(window);
    assert!(!fits(event, &source));
    assert!(!captured(part, &source));
}

#[test]
fn an_investigation_holds_no_counters_beside_its_own_rows() {
    let (_, mut source) = investigation(&failed_insert());
    let counters = || {
        let set = NativeCounterSet {
            identity: NativeIdentity::new("system.events"),
            scope: MeasurementScope::Database,
            counters: vec![NativeCounterSample::gauge(
                "Query",
                4,
                CounterUnit::Count,
                MeasurementScope::Database,
                "system.events",
                "Query",
            )],
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            properties: Default::default(),
        };
        crate::ObservationBody::CounterSet(Box::new(set))
    };
    assert!(!crate::telemetry::capture_holds_body(counters(), &source));
    // The set itself is fine: a read without a scope may hold it.
    source.observation = SourceObservation::plain_snapshot(source.observation.snapshot().unwrap().clone());
    assert!(crate::telemetry::capture_holds_body(counters(), &source));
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
    header.sources.push(StateSourceCoverage::collected(WorkerPool::READ.source.name.into(), 1));
    header.records += 1;
    for point in warnings.iter().chain([&pool]) {
        assert!(point.is_valid() && capture_holds(point.clone(), &source));
        let record = TelemetryRecord::Operational(crate::Observation::sample(
            point.source_name(),
            point.identity().key().unwrap(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Clickhouse(
                culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(Box::new(point.clone())),
            )),
        ));
        assert!(
            matches!(DiagnosticOriginalCondition::from_record(&source,&record),Some(DiagnosticOriginalCondition::Engine(EngineCondition::Clickhouse(ClickhouseCondition::Recorded(ClickHouseOriginalCondition {incident,subject:Some(_)})))) if incident.declared().of == TroubleOf::Server)
        );
    }
    assert_eq!(source.diagnostic_scope().unwrap().measurement_scope, culprit_model::MeasurementScope::Node);
    source.partition = SourcePartition::Target;
    assert!(warnings.iter().all(|point| !capture_holds(point.clone(), &source)));
}

#[test]
fn an_investigation_keeps_its_own_request_from_the_selection_to_the_retained_range() {
    use crate::facts::EngineFact;
    use culprit_protocol::TelemetryRange;

    let failure = failed_insert();
    let (scope, source) = investigation(&failure);
    let request = |scope: &ClickHouseInvestigation| CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::target_snapshot(SnapshotDataset::Operational, asks_for(scope)),
        budget: Default::default(),
    };
    request(&scope).validate().unwrap();
    source.matches_request(&request(&scope)).unwrap();
    let other = ClickHouseInvestigation { table: Some("orders".into()), ..scope.clone() };
    assert!(source.matches_request(&request(&other)).is_err(), "another table is another request");
    assert_eq!(source.observation.range().unwrap(), TelemetryRange::Focused { key: scope.key().unwrap() });
    assert!(RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution).matches(&request(&scope)));

    let selected = EngineFact::from(asks_for(&scope));
    assert!(selected.is_recorded_execution_selection(SnapshotDataset::Operational));
    assert!(!selected.is_recorded_execution_selection(SnapshotDataset::Settings));
    let mut diagnostic = DiagnosticScope {
        target: source.target.clone(),
        partition: SourcePartition::Target,
        source: CLICKHOUSE_OPERATIONAL_SOURCE.into(),
        population: DiagnosticPopulation::Source {
            source: DiagnosticSourceKind::Engine(EngineConditionSource::Clickhouse(
                ClickhouseConditionFamily::Operational,
            )),
            range: TelemetryRange::Current,
        },
        measurement_scope: culprit_model::MeasurementScope::Database,
        native_epoch: None,
        only_writer: false,
        hidden_start: None,
    };
    assert!(RecordedExecutionFocus::is_asked_in(&diagnostic, SnapshotDataset::Operational, &selected));
    let CollectionTarget::Database(database) = &mut diagnostic.target else { unreachable!() };
    database.incarnation = Some("different-generation".into());
    assert!(!RecordedExecutionFocus::is_asked_in(&diagnostic, SnapshotDataset::Operational, &selected));

    let mut mislabelled = source.observation.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut mislabelled else { unreachable!() };
    snapshot.dataset = SnapshotDataset::Settings;
    assert_eq!(mislabelled.collection(), TelemetryCollection::Snapshot(SnapshotDataset::Operational));
    assert!(!mislabelled.covers_request());
}
