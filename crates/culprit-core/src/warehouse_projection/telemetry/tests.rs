use super::ordered_samples;
use crate::telemetry::ResourceMeasurement;
use culprit_model::{
    MeasurementScope,
    resources::{DataIoAccounting, ResourceLimitBasis, ResourceMetricSample, ResourceStatistic, ResourceUnit},
};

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
        "{}{}{}",
        culprit_mssql_portable::advice_fragments::ALTER_DATABASE.as_str(),
        culprit_model::SensitiveKind::DatabaseName.sql_placeholder(),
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
    assert!(projected.processes.iter().all(|p| p.database.is_none() && p.login.is_none()));
    assert_eq!(projected.resources[0].object.as_deref(), Some("….dbo.orders"));
    assert_eq!(projected.processes[0].procedure.as_deref(), Some("….dbo.sp_replay"));
    assert_eq!(projected.objects, vec!["….dbo.orders"]);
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
    for canary in ["canary_replay_db", "CANARY_REPLAY_VAL", "canary_replay_login"] {
        assert!(!presented_json.contains(canary), "warehouse replay leaked `{canary}`: {presented_json}");
    }
    assert!(presented_json.contains(&expected_rcsi), "warehouse replay lost RCSI SQL: {presented_json}");
    assert!(presented_json.contains("….dbo.orders"), "warehouse replay lost placeholder table: {presented_json}");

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
    assert_eq!(mysql_projected.resources[0].object.as_deref(), Some("….orders"));
    assert_eq!(mysql_projected.processes[0].procedure.as_deref(), Some("….sp_replay"));
    assert_eq!(mysql_projected.objects, vec!["….orders"]);
    assert!(mysql_projected.processes.iter().all(|p| p.database.is_none()));
    let mysql_wire = serde_json::to_string(&mysql_projected).unwrap();
    assert!(!mysql_wire.contains("canary_mysql_replay_db"), "MySQL replay leaked db: {mysql_wire}");
    assert!(!mysql_wire.contains("CANARY_MYSQL_REPLAY_VAL"), "MySQL replay leaked val: {mysql_wire}");
}
