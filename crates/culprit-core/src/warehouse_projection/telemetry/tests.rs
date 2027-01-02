use super::{BuiltinWarehouseProjection, EvidenceFamily, WarehouseWindowGap, ordered_samples, tells_of};
use crate::EngineReportKind;
use crate::telemetry::{
    CollectionDescription, ResourceMeasurement, SourceObservation, StateSnapshotDescription, TelemetryRecord,
};
use crate::test_support::captures::{self, ReadOnlyFixture};
use culprit_evidence::analytical::test_support::retained::OriginalRefusal;
use culprit_model::{
    DatabaseIdentity, MeasurementScope, StateSourceCoverage,
    resources::{DataIoAccounting, ResourceLimitBasis, ResourceMetricSample, ResourceStatistic, ResourceUnit},
};
use culprit_mssql::own_reports::MssqlReportKind;

fn resource(at: &str, value: f64) -> ResourceMeasurement {
    ResourceMeasurement {
        data_io_accounting: DataIoAccounting::DataFiles,
        at: at.into(),
        replica_id: None,
        replica_role: None,
        metrics: vec![ResourceMetricSample {
            key: "cpu".into(),
            unit: ResourceUnit::Percent,
            scope: MeasurementScope::Database,
            statistic: ResourceStatistic::Mean,
            period_ms: Some(15_000),
            limit_basis: ResourceLimitBasis::DatabaseLimit,
            value: Some(value),
        }],
    }
}

/// A capture that the window doesn't expect is never read, so its report would be missing without a word.
#[test]
fn a_window_reads_every_capture_that_an_engines_own_report_puts_into_it() {
    let (mut source, _) = captures::session_memory();
    let header = source.observation.snapshot().unwrap().clone();
    let reports = EngineReportKind::of_captures().filter_map(EngineReportKind::saved);
    let listed: Vec<_> = reports.filter(|saved| saved.window.is_some()).collect();
    assert!(!listed.is_empty());
    for saved in listed {
        source.target = DatabaseIdentity::server(saved.engine.clone(), "orders", "server.invalid", 1, None).into();
        for &dataset in &saved.datasets {
            let mut header = StateSnapshotDescription { dataset, ..header.clone() };
            if let Some(only) = saved.only_sources() {
                header.sources = vec![StateSourceCoverage::collected(only[0].into(), 0)];
            }
            source.observation = SourceObservation::plain_snapshot(header);
            assert!(tells_of(&source, &BuiltinWarehouseProjection), "{:?}: {dataset:?}", saved.kind);
            assert!(EngineReportKind::in_windows(&source).any(|(kind, _)| kind == saved.kind), "{:?}", saved.kind);
        }
    }
}

#[test]
fn warehouse_samples_keep_original_clocks_and_order_by_instant() {
    let second = "2026-03-04T10:00:00Z";
    let next = "2026-03-04T10:00:00.000000001Z";
    let earlier = "2026-03-04T11:59:59+02:00";
    let same = "2026-03-04T10:00:00.000Z";
    let readings = [resource(next, 40.0), resource(second, 20.0), resource(earlier, 10.0), resource(same, 30.0)];
    let ordered = ordered_samples(readings.iter()).unwrap();
    let observed: Vec<_> = ordered.iter().map(|sample| (sample.at.as_str(), sample.cpu_pct)).collect();
    assert_eq!(observed, [(earlier, Some(10.0)), (second, Some(20.0)), (same, Some(30.0)), (next, Some(40.0))]);
    assert!(ordered.iter().all(crate::ResourceSample::has_consistent_measurement));
    assert!(ordered_samples([resource("unknown", 80.0)].iter()).is_err());
}

#[test]
fn warehouse_deadlock_replay_routes_projected_deadlocks_through_redaction() {
    use crate::WindowTelemetry;
    use culprit_model::AdviceDisclosure;
    use culprit_model::deadlock::{DeadlockFixKind, DeadlockPattern, DeadlockProcess, DeadlockResource, LockHolder};
    use culprit_portable_roster::engine_ids::{MSSQL, MYSQL};

    let roster = culprit_portable_roster::builtin_roster();
    let mssql = roster.require(&MSSQL).unwrap();
    let mysql = roster.require(&MYSQL).unwrap();
    let expected_rcsi = format!(
        "{}[canary_replay_db]{}",
        culprit_mssql_portable::advice_fragments::ALTER_DATABASE.as_str(),
        culprit_mssql_portable::advice_fragments::SET_RCSI_WITH_ROLLBACK.as_str(),
    );

    // 1. MSSQL key-lookup canary DeadlockEvent projected through warehouse window telemetry replay.
    let mssql_event = culprit_protocol::DeadlockEvent {
        position: culprit_model::plan::digest(b"replay-mssql-pos"),
        file_id: culprit_model::plan::digest(b"replay-mssql-file"),
        file_offset: "42".into(),
        graph_ordinal: 0,
        at: "2026-10-25T03:30:00Z".into(),
        processes: vec![
            DeadlockProcess {
                id: "p1".into(),
                session: Some("61".into()),
                victim: true,
                statement: Some("SELECT id FROM dbo.orders WHERE note = N'CANARY_REPLAY_VAL'".into()),
                procedure: Some("canary_replay_db.dbo.sp_replay".into()),
                login: Some("canary_replay_login".into()),
                database: Some("canary_replay_db".into()),
                ..Default::default()
            },
            DeadlockProcess {
                id: "p2".into(),
                session: Some("64".into()),
                victim: false,
                database: Some("canary_replay_db".into()),
                ..Default::default()
            },
        ],
        resources: vec![
            DeadlockResource {
                id: "r1".into(),
                kind: "keylock".into(),
                object: Some("canary_replay_db.dbo.orders".into()),
                index: Some("ix_orders_status".into()),
                holders: vec![LockHolder { process: "p1".into(), mode: Some("S".into()) }],
                waiters: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
            },
            DeadlockResource {
                id: "r2".into(),
                kind: "keylock".into(),
                object: Some("canary_replay_db.dbo.orders".into()),
                index: Some("PK_orders".into()),
                holders: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p1".into(), mode: Some("S".into()) }],
            },
        ],
        pattern: DeadlockPattern::KeyLookup,
    };
    let projected = mssql_event
        .graph("system_health", culprit_model::MeasurementScope::Database, mssql)
        .expect("valid retained event");
    assert_eq!(projected.advice_engine(), Some(&MSSQL));
    assert!(projected.processes.iter().all(|p| p.database.as_deref() == Some("canary_replay_db")));
    assert_eq!(projected.processes[0].login.as_deref(), Some("canary_replay_login"));
    assert_eq!(projected.resources[0].object.as_deref(), Some("canary_replay_db.dbo.orders"));
    assert_eq!(projected.processes[0].procedure.as_deref(), Some("canary_replay_db.dbo.sp_replay"));
    assert_eq!(projected.objects, vec!["canary_replay_db.dbo.orders"]);
    let rcsi = projected
        .fixes
        .iter()
        .find(|f| f.kind == Some(DeadlockFixKind::ReadCommittedSnapshot))
        .expect("replayed MSSQL deadlock retains RCSI fix");
    assert_eq!(
        rcsi.sql.as_ref().unwrap().render(AdviceDisclosure::Granted, mssql.dialect(), mssql.grammar()).unwrap(),
        expected_rcsi
    );
    let telemetry = WindowTelemetry { deadlocks: vec![projected.clone()], ..Default::default() };
    let presented = culprit_model::present_json_for_owners(&telemetry, &roster, AdviceDisclosure::Redacted).unwrap();
    let presented_json = serde_json::to_string(&presented).unwrap();
    assert!(!presented_json.contains("CANARY_REPLAY_VAL"), "{presented_json}");
    assert!(presented_json.contains(&expected_rcsi), "warehouse replay lost RCSI SQL: {presented_json}");
    assert!(
        presented_json.contains("canary_replay_db.dbo.orders"),
        "warehouse replay lost the table: {presented_json}"
    );

    // 2. MySQL 2-part canary DeadlockEvent projected through warehouse window telemetry replay.
    let mysql_event = culprit_protocol::DeadlockEvent {
        position: culprit_model::plan::digest(b"replay-mysql-pos"),
        file_id: culprit_model::plan::digest(b"replay-mysql-file"),
        file_offset: "10".into(),
        graph_ordinal: 0,
        at: "2026-10-25T03:30:00Z".into(),
        processes: vec![
            DeadlockProcess {
                id: "1".into(),
                session: Some("101".into()),
                victim: true,
                statement: Some("UPDATE orders SET note = 'CANARY_MYSQL_REPLAY_VAL'".into()),
                procedure: Some("canary_mysql_replay_db.sp_replay".into()),
                database: Some("canary_mysql_replay_db".into()),
                ..Default::default()
            },
            DeadlockProcess {
                id: "2".into(),
                session: Some("102".into()),
                victim: false,
                database: Some("canary_mysql_replay_db".into()),
                ..Default::default()
            },
        ],
        resources: vec![DeadlockResource {
            id: "r1".into(),
            kind: "RECORD".into(),
            object: Some("canary_mysql_replay_db.orders".into()),
            index: Some("PRIMARY".into()),
            holders: vec![LockHolder { process: "1".into(), mode: Some("X".into()) }],
            waiters: vec![LockHolder { process: "2".into(), mode: Some("X".into()) }],
        }],
        pattern: DeadlockPattern::Cycle,
    };
    let mysql_projected = mysql_event
        .graph("InnoDB status", culprit_model::MeasurementScope::Server, mysql)
        .expect("valid retained event");
    assert_eq!(mysql_projected.advice_engine(), Some(&MYSQL));
    assert_eq!(mysql_projected.resources[0].object.as_deref(), Some("canary_mysql_replay_db.orders"));
    assert_eq!(mysql_projected.processes[0].procedure.as_deref(), Some("canary_mysql_replay_db.sp_replay"));
    assert_eq!(mysql_projected.objects, vec!["canary_mysql_replay_db.orders"]);
    assert!(mysql_projected.processes.iter().all(|p| p.database.as_deref() == Some("canary_mysql_replay_db")));
    let mysql_wire = serde_json::to_string(&mysql_projected).unwrap();
    assert!(!mysql_wire.contains("CANARY_MYSQL_REPLAY_VAL"), "MySQL replay leaked val: {mysql_wire}");
}

type Read = (CollectionDescription, Vec<TelemetryRecord>);

/// What a window tells about one read, and how often it names the read as one that it can't explain.
/// `refused` is set for a row that today's export no longer writes.
async fn window(
    (source, rows): Read,
    family: EvidenceFamily,
    refused: Option<OriginalRefusal>,
) -> (crate::WindowTelemetry, usize) {
    let (at, families) = ("2020-01-01T12:00:00Z", [family]);
    let capture = match refused {
        None => ReadOnlyFixture::capture_selected(source, rows, 980_001, at, &families).await,
        Some(refusal) => {
            ReadOnlyFixture::capture_selected_for_refusal(source, rows, 980_001, at, &families, refusal).await
        }
    };
    let captures = [&capture];
    let windows = super::recorded_windows(&captures, &|| Ok(())).unwrap();
    let mut gaps = Vec::new();
    let roster = crate::telemetry::fixture::fixture_roster();
    let telemetry =
        super::project(&captures, windows, roster, &super::BuiltinWarehouseProjection, &mut gaps, &|| Ok(())).unwrap();
    let original = super::from_capture(&capture).unwrap();
    for gap in &gaps {
        assert!(matches!(gap, WarehouseWindowGap::UnsupportedOriginal { original: named } if *named == original));
    }
    (telemetry.unwrap_or_default(), gaps.len())
}

/// These reads used to disappear from the window without a word when one of their rows was damaged.
#[tokio::test]
async fn a_window_names_the_read_that_it_cannot_explain() {
    let listed = |telemetry: &crate::WindowTelemetry, kind| {
        telemetry.engine_reports.iter().filter(|one| one.report.kind() == EngineReportKind::Mssql(kind)).count()
    };
    let told = |telemetry: &crate::WindowTelemetry| {
        let [storage, clerks] = [MssqlReportKind::Storage, MssqlReportKind::MemoryClerks];
        assert_eq!(telemetry.engine_reports.len(), listed(telemetry, storage) + listed(telemetry, clerks));
        [listed(telemetry, storage), listed(telemetry, clerks), telemetry.memory_grants.len()]
    };
    let late = "2020-01-01T12:00:02Z";
    let clock = Some(OriginalRefusal::UnscopedSample);
    for (read, path, value, refused, whole) in [
        (captures::storage as fn() -> Read, "/0/data/body/data/fact/data/observed_at", late, clock, [1, 0, 0]),
        (captures::memory_clerks, "/0/data/body/data/counters/1/native_object", "another-native-view", None, [0, 1, 0]),
        (captures::session_memory, "/0/data/body/data/fact/data/observed_at", late, clock, [0, 0, 1]),
    ] {
        let (telemetry, gaps) = window(read(), EvidenceFamily::OperationalSamples, None).await;
        assert_eq!((told(&telemetry), gaps), (whole, 0), "a whole read is told, and none of the others is missed");
        let (source, rows) = read();
        let mut rows = serde_json::to_value(rows).unwrap();
        *rows.pointer_mut(path).unwrap() = value.into();
        let damaged = (source, serde_json::from_value(rows).unwrap());
        let (telemetry, gaps) = window(damaged, EvidenceFamily::OperationalSamples, refused).await;
        assert_eq!((told(&telemetry), gaps), ([0, 0, 0], 1), "{path}");
    }
}

#[tokio::test]
async fn a_window_has_the_sessions_of_a_poll_if_somebody_asked_for_them() {
    for (family, polls) in [(EvidenceFamily::ActivityObservations, 1), (EvidenceFamily::OperationalSamples, 0)] {
        let (telemetry, gaps) = window(captures::activity(), family, None).await;
        assert_eq!((telemetry.activity.len(), gaps), (polls, 0), "{family:?}");
    }
}

#[tokio::test]
async fn a_window_names_a_capture_once_however_many_of_its_reads_are_damaged() {
    let mut captured = Vec::new();
    for (sequence, (source, rows)) in [(980_001, captures::storage()), (980_002, captures::memory_clerks())] {
        let (at, families) = ("2020-01-01T12:00:00Z", [EvidenceFamily::OperationalSamples]);
        captured.push(ReadOnlyFixture::capture_selected(source, rows, sequence, at, &families).await);
    }
    let mut gaps = Vec::new();
    for capture in [&captured[0], &captured[0], &captured[1]] {
        let (native_clock, roster) = (&super::WindowNativeClock::Unknown, crate::telemetry::fixture::fixture_roster());
        let damaged = Err::<(), _>(culprit_model::Error::invalid("damaged"));
        let told = super::WindowCapture { capture, native_clock, roster }.explained(Some(damaged), &mut gaps);
        assert_eq!(told.unwrap(), None);
    }
    let named = gaps.iter().map(|gap| match gap {
        WarehouseWindowGap::UnsupportedOriginal { original } => original.clone(),
        other => panic!("{other:?}"),
    });
    assert_eq!(
        named.collect::<Vec<_>>(),
        captured.iter().map(|one| super::from_capture(one).unwrap()).collect::<Vec<_>>()
    );
}
