use culprit_clickhouse_knowledge::evidence::{
    CLICKHOUSE_OPERATIONAL_SOURCE, ClickHouseCountedFailures, ClickHouseExecution, ClickHouseExecutionPressure,
    ClickHouseFailure, ClickHouseObservation, ClickHousePopulation, ClickHousePressureEvent, ClickHouseQueryFamily,
    ClickHouseQueryResources, ClickHouseRequestIdentity, ClickHouseViewEvent, ClickhouseFact,
};
use culprit_clickhouse_knowledge::reads::{DeclaredRead, execution_pressure::ExecutionPressure, failures::Failures};
use culprit_core::telemetry::*;
use culprit_model::DatabaseIdentity;
use culprit_model::{coverage::StateSourceCoverage, plan::DefinitionPayload, time::SourceContinuity};
use culprit_protocol::{CollectionTarget, SourcePartition, own_rows::Lends};

pub fn clickhouse_failure() -> (CollectionDescription, TelemetryRecord) {
    let failure = ClickHouseObservation::Failure(ClickHouseFailure {
        node: "node-a".into(),
        database: "sales".into(),
        query_id: "failed-insert".into(),
        initial_query_id: "failed-insert".into(),
        family: "941122".into(),
        started_us: 1735732800000000,
        ended_us: 1735732802000000,
        outcome: "ExceptionWhileProcessing".into(),
        exception_code: 252,
        exception_name: "TOO_MANY_PARTS".into(),
        query_duration_ms: 2000,
        read_rows: 0,
        read_bytes: 0,
        written_rows: 0,
        written_bytes: 0,
        memory_usage: 65536,
        tables: vec!["sales.orders".into()],
        total_tables: 1,
        counted: Some(ClickHouseCountedFailures { failures: 1, runs: 1 }),
        profile: [("SelectedParts".into(), 3)].into(),
    });
    let mut db = DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::CLICKHOUSE,
        "sales",
        "ch.example.test",
        8443,
        Some("node-a".into()),
    );
    db.incarnation = Some("637839ab-45c7-4091-b729-94717b33d2e4".into());
    let source_name = failure.source_name();
    let source = CollectionDescription {
        target: CollectionTarget::Database(db),
        partition: SourcePartition::Target,
        source: CLICKHOUSE_OPERATIONAL_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2025-01-01T12:01:00Z".into(),
            observed_until: "2025-01-01T12:01:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::observed(source_name.into(), 1, true)],
        }),
    };
    let record = TelemetryRecord::Operational(culprit_core::Observation::sample(
        source_name,
        failure.identity().key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
            culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(Box::new(failure)),
        )),
    ));
    (source, record)
}

/// The row of ClickHouse in this record.
pub fn observed(record: &TelemetryRecord) -> Option<&ClickHouseObservation> {
    Lends::<ClickhouseFact>::lend(record.operational()?)?.observation()
}

/// Of each of these families, five inserts ran and all of them failed. That is just enough for an incident. ClickHouse
/// names a family by a number.
pub fn clickhouse_repeated_failures(families: &[u64]) -> (CollectionDescription, Vec<TelemetryRecord>) {
    clickhouse_counted_failures(families, 5)
}

/// As [`clickhouse_repeated_failures`], when the read has room for only so many of the five. The server counted them all.
pub fn clickhouse_counted_failures(families: &[u64], shown: usize) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, original) = clickhouse_failure();
    let Some(ClickHouseObservation::Failure(one)) = observed(&original) else { panic!("a failure") };
    let failed = |family: u64, nth: usize| {
        let query_id = format!("{family}-{nth}");
        let failure = ClickHouseObservation::Failure(ClickHouseFailure {
            initial_query_id: query_id.clone(),
            query_id,
            family: family.to_string(),
            counted: Some(ClickHouseCountedFailures { failures: 5, runs: 5 }),
            ..one.clone()
        });
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            failure.source_name(),
            failure.identity().key().unwrap(),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
                culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(Box::new(failure)),
            )),
        ))
    };
    let mut records = Vec::new();
    for &family in families {
        records.extend((1..=shown).map(|nth| failed(family, nth)));
    }
    let most = Failures::READ.row_limit as usize;
    assert!(records.len() <= most, "a server is never asked for so many failures at once");
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { unreachable!() };
    header.records = records.len() as u32;
    let coverage = &mut header.sources[0];
    *coverage = StateSourceCoverage::collected(coverage.source.clone(), header.records);
    (source, records)
}

pub fn clickhouse_failure_with_family() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
    let (mut source, failure) = clickhouse_failure();
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { unreachable!() };
    let family = ClickHouseObservation::QueryFamily(ClickHouseQueryFamily {
        resources: Some(Box::new(ClickHouseQueryResources {
            bytes_read: 0,
            max_memory_bytes: 65536,
            total_cpu_us: 12000,
            cpu_samples: 3,
            latency_samples: 2,
            p95_ms: Some(50.),
            stddev_ms: 845_000.0_f64.sqrt(),
            network_send_us: None,
            bytes_written: None,
            examples: vec![ClickHouseExecution {
                tables: vec!["sales.orders".into()],
                endpoint: Some("checkout".into()),
                focus: ClickHouseRequestIdentity {
                    node: "node-a".into(),
                    database: "sales".into(),
                    query_id: "successful-insert".into(),
                    started_us: 1735732780000000,
                    ended_us: 1735732780050000,
                },
                family: "941122".into(),
                client: None,
                statement: None,
                outcome: "QueryFinish".into(),
                exception_code: 0,
                query_duration_ms: 50,
                read_rows: 0,
                read_bytes: 0,
                written_rows: 1,
                written_bytes: 8,
                memory_usage: 8192,
                profile: [("SelectedMarks".into(), 2)].into(),
            }],
        })),
        node: "node-a".into(),
        database: "sales".into(),
        family: "941122".into(),
        from: "2025-01-01T11:46:00Z".into(),
        until: header.observed_from.clone(),
        population: ClickHousePopulation { executions: 20, elapsed_ms: 14000, families: 5, parts: vec![] },
        parts: vec![],
        first_seen: "2025-01-01T11:59:00Z".into(),
        last_seen: "2025-01-01T12:00:00Z".into(),
        sample: DefinitionPayload::sql_with_grammar(
            "INSERT INTO sales.orders VALUES (9264)",
            roster.require(&culprit_portable_roster::engine_ids::CLICKHOUSE).unwrap().grammar(),
        ),
        executions: 3,
        failures: 1,
        elapsed_ms: 2100,
        max_ms: 2000,
        rows_read: 0,
        bytes_read: 0,
        rows_returned: 0,
    });
    let source_name = family.source_name();
    header.records += 1;
    header.sources.push(StateSourceCoverage::observed(source_name.into(), 1, true));
    let record = TelemetryRecord::Operational(culprit_core::Observation::sample(
        source_name,
        family.identity().key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
            culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(Box::new(family)),
        )),
    ));
    (source, vec![failure, record])
}

/// A terminal query and a view incident with independent lifecycles in one archived baseline.
pub fn clickhouse_incident_capture() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut records) = clickhouse_failure_with_family();
    let sibling = ClickHouseObservation::ViewEvent(ClickHouseViewEvent {
        node: "node-a".into(),
        database: "sales".into(),
        view_name: "sales.rollup".into(),
        view_target: "sales.daily".into(),
        initial_query_id: "view-insert".into(),
        ended_us: 1735732802000000,
        view_duration_ms: 2,
        outcome: "ExceptionWhileProcessing".into(),
        exception_code: 6,
        read_rows: 1,
        written_rows: 0,
        cpu_us: None,
    });
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { panic!() };
    header.records += 1;
    header.sources.push(StateSourceCoverage::collected(sibling.source_name().into(), 1));
    records.push(TelemetryRecord::Operational(culprit_core::Observation::sample(
        sibling.source_name(),
        sibling.identity().key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
            culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(Box::new(sibling)),
        )),
    )));
    (source, records)
}

/// Preserve the exact event, value, execution and family through warehouse publication and replay.
pub fn clickhouse_archive_capture() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut records) = clickhouse_incident_capture();
    let request = ClickHouseRequestIdentity {
        node: "node-a".into(),
        database: "sales".into(),
        query_id: "slow-select".into(),
        started_us: 1735732770000000,
        ended_us: 1735732772000000,
    };
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { unreachable!() };
    let count = u32::try_from(ClickHousePressureEvent::ALL.len()).unwrap();
    header.sources.push(StateSourceCoverage::collected(ExecutionPressure::READ.source.name.into(), count));
    header.records += count;
    for &event in ClickHousePressureEvent::ALL {
        let point = ClickHouseObservation::ExecutionPressure(ClickHouseExecutionPressure {
            request: request.clone(),
            family: "4529".into(),
            query_duration_ms: 2000,
            event,
            value: event.minimum() + 1,
        });
        records.push(TelemetryRecord::Operational(culprit_core::Observation::sample(
            point.source_name(),
            point.identity().key().unwrap(),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
                culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(Box::new(point)),
            )),
        )));
    }
    (source, records)
}
