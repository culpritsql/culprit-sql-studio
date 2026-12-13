use culprit_core::SnapshotDraft as Snapshot;
use culprit_core::operations::*;
use culprit_model::{
    CollectorNote, EngineId, FileKind, check_evidence::CheckStatus, finding::Actionability, resources::FileScope,
};
use culprit_model::{
    measurement::CounterReading,
    resources::{OperationalCounter, OperationalCounterKind, SequenceCapacity},
};

fn snapshot(engine: EngineId) -> Snapshot {
    let name = match engine.as_str() {
        "mssql" => "mssql-demo",
        "postgres" => "postgres-demo",
        "yugabyte" => "yugabyte-demo",
        "mysql" => "mysql-demo",
        "sqlite" => "sqlite-demo",
        "clickhouse" => "clickhouse-demo",
        _ => unreachable!("fixture requires a built-in engine"),
    };
    let mut s: Snapshot = serde_json::from_str(
        &std::fs::read_to_string(format!("{}/../../fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"))).unwrap(),
    )
    .unwrap();
    s.taken_at = "2026-10-20T12:00:00Z".into();
    s.observations.clear();
    s
}

#[test]
fn ysql_foreign_keys_normalize_compatible_text_aliases() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::YUGABYTE);
    let fk = s.foreign_keys[0].clone();
    for (schema, table, name, data_type) in [
        (&fk.schema, &fk.table, &fk.columns[0], "character varying(64)"),
        (&fk.ref_schema, &fk.ref_table, &fk.ref_columns[0], "text"),
    ] {
        s.columns.iter_mut().find(|c| &c.schema == schema && &c.table == table && &c.name == name).unwrap().data_type =
            data_type.into();
    }
    let id = format!("unindexed-fk:type-mismatch:{}.{}({})", fk.schema, fk.table, fk.columns[0]);
    let report = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(!report.findings.iter().any(|f| f.id.as_str() == id));
    s.columns
        .iter_mut()
        .find(|c| c.schema == fk.schema && c.table == fk.table && c.name == fk.columns[0])
        .unwrap()
        .data_type = "bigint".into();
    assert!(
        {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings
        .iter()
        .any(|f| f.id.as_str() == id)
    );
}

#[test]
fn unavailable_indexes_do_not_prove_missing_foreign_key_indexes() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::POSTGRES);
    s.indexes.clear();
    crate::check_analysis::record(
        &mut s,
        "indexes",
        culprit_model::coverage::SourceState::Unavailable,
        Some("Reading indexes failed: permission denied"),
    );
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(!r.findings.iter().any(|f| f.check == "unindexed-fk"));
    assert_eq!(r.assessments.iter().find(|c| c.check == "unindexed-fk").unwrap().status, CheckStatus::Unavailable);
    assert!(
        {
            let report: &culprit_core::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::index_advice_in(
                report,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .candidates
        .iter()
        .all(|c| c.sql.is_none())
    );
}

#[test]
fn missing_query_data_is_not_assessed_healthy() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::POSTGRES);
    s.workload = None;
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(r.assessments.iter().find(|c| c.check == "regression").unwrap().status, CheckStatus::Unavailable);
}

#[test]
fn native_deadlock_history_is_unavailable_without_promising_a_rescan_or_reporting_zero() {
    let report = {
        let snapshot = snapshot(culprit_portable_roster::engine_ids::YUGABYTE);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let dashboard = {
        let report: &culprit_core::Report = &report;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let tile = dashboard.tile(culprit_core::TileKey::Deadlocks).unwrap();
    assert_eq!(tile.status, culprit_core::TileStatus::Unavailable);
    assert!(tile.takeaway.contains("unavailable"));
    assert!(tile.detail.as_deref().unwrap().contains("distributed deadlocks"));
    assert!(tile.detail.as_deref().unwrap().contains("YB-TServer logs"));
    assert!(!tile.detail.as_deref().unwrap().contains("Scan again"));
    assert!(tile.metrics.is_empty(), "unavailable history cannot establish a zero count");

    let mut available_engine = snapshot(culprit_portable_roster::engine_ids::POSTGRES);
    available_engine.deadlocks = None;
    let dashboard = {
        let report: &culprit_core::Report = &{
            let snapshot = available_engine;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(dashboard.tile(culprit_core::TileKey::Deadlocks).unwrap().takeaway.contains("didn't read"));
}

#[test]
fn file_capacity_separates_growth_room_hard_limits_and_shared_context() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::MSSQL);
    let space = SpaceUsage {
        origin: None,
        parts: vec![],
        name: "log".into(),
        name_token: None,
        kind: FileKind::Log,
        scope: FileScope::Database,
        total_bytes: 100.0,
        used_bytes: 98.0,
        growth_enabled: Some(true),
        limit_bytes: None,
        reuse_wait: Some("ACTIVE_TRANSACTION".into()),
    };
    s.push_space(space);
    let r = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(
        r.findings.iter().find(|f| f.check == "storage-capacity").unwrap().actionability,
        Actionability::Information
    );
    s.spaces_mut().next().unwrap().growth_enabled = Some(false);
    let r = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(
        r.findings.iter().find(|f| f.check == "storage-capacity").unwrap().actionability,
        Actionability::NeedsAttention
    );
    s.spaces_mut().next().unwrap().scope = FileScope::Server;
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(
        r.findings.iter().find(|f| f.check == "storage-capacity").unwrap().actionability,
        Actionability::Information
    );
}

#[test]
fn bigint_limits_are_exact_and_cycling_is_not_called_exhaustion() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::MSSQL);
    let mut seq = SequenceCapacity {
        name: "dbo.orders.id".into(),
        table: Some("dbo.orders".into()),
        current: "9223372036854775806".into(),
        minimum: "-9223372036854775808".into(),
        maximum: "9223372036854775807".into(),
        increment: "1".into(),
        cycles: false,
        allocated: true,
    };
    assert_eq!(seq.remaining().unwrap().0, 1);
    s.push_sequence(seq.clone());
    assert!(
        {
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings
        .iter()
        .any(|f| f.check == "sequence-capacity")
    );
    seq.cycles = true;
    s.set_sequences(vec![seq]);
    assert!(
        !{
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings
        .iter()
        .any(|f| f.check == "sequence-capacity")
    );
}

#[test]
fn multixact_age_is_independent_of_ordinary_xid_age() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::POSTGRES);
    let age = FreezeAge { subject: "public.events".into(), age: 1_500_000_000.0, freeze_max_age: Some(400_000_000.0) };
    let fact = culprit_core::facts::PostgresFact::MultixactFreezeAge(age);
    s.observations.push(culprit_core::Observation::database(
        culprit_core::source_id::MULTIXACTS,
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(fact)),
    ));
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(r.findings.iter().any(|f| f.check == "multixact-age"));
}

#[test]
fn retained_errors_and_shared_redo_waits_are_information() {
    for (engine, kind, scope) in [
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            OperationalCounterKind::SubscriptionApplyErrors,
            FileScope::Database,
        ),
        (culprit_portable_roster::engine_ids::MYSQL, OperationalCounterKind::RedoLogWaits, FileScope::Server),
    ] {
        let mut s = snapshot(engine.clone());
        s.push_counter(OperationalCounter {
            kind,
            subject: "worker".into(),
            scope,
            count: 10000.0,
            since: Some("2025-01-01T00:00:00Z".into()),
            last_event_at: None,
            before: None,
        });
        let r = {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let f = r.findings.iter().find(|f| f.check == "operational-errors").unwrap();
        assert_eq!(f.actionability, Actionability::Information);
        assert!(f.summary.contains("historical information") || f.summary.contains("whole server"));
    }
}

#[test]
fn counter_comparisons_require_same_reset_and_increasing_counts() {
    let mut a = snapshot(culprit_portable_roster::engine_ids::POSTGRES);
    a.taken_at = "2026-10-20T10:00:00Z".into();
    a.push_counter(OperationalCounter {
        kind: OperationalCounterKind::StandbyConflicts,
        subject: "db".into(),
        scope: FileScope::Database,
        count: 10.0,
        since: Some("2026-10-01T00:00:00Z".into()),
        last_event_at: None,
        before: None,
    });
    let mut b = a.clone();
    b.taken_at = "2026-10-20T12:00:00Z".into();
    b.counters_mut().next().unwrap().count = 25.0;
    compare(&a, &mut b);
    assert_eq!(b.counters_mut().next().unwrap().before.as_ref().unwrap().count, 10.0);
    b.counters_mut().next().unwrap().since = Some("2026-10-20T11:00:00Z".into());
    compare(&a, &mut b);
    assert!(b.counters_mut().next().unwrap().before.is_none());
    b.counters_mut().next().unwrap().since = a.counters_mut().next().unwrap().since.clone();
    b.counters_mut().next().unwrap().count = 5.0;
    compare(&a, &mut b);
    assert!(b.counters_mut().next().unwrap().before.is_none());
}

#[test]
fn galera_donor_and_historical_flow_control_do_not_become_outages() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::MYSQL);
    culprit_core::facts::mysql::set_cluster_health(
        &mut s,
        Some(ClusterHealth {
            ready: Some(true),
            connected: Some(true),
            primary_component: Some(true),
            local_state: Some("Donor/Desynced".into()),
            flow_control_paused: Some(0.5),
        }),
    );
    let r = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(
        r.findings.iter().find(|f| f.check == "cluster-health").unwrap().actionability,
        Actionability::Information
    );
    culprit_core::facts::mysql::cluster_health_mut(&mut s).unwrap().ready = Some(false);
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(
        r.findings.iter().find(|f| f.check == "cluster-health").unwrap().actionability,
        Actionability::NeedsAttention
    );
}

#[test]
fn a_large_wal_is_not_proof_of_a_blocked_checkpoint() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::SQLITE);
    culprit_core::facts::sqlite::set_file_health(
        &mut s,
        Some(SqliteFileHealth { wal_bytes: Some(512.0 * 1024.0 * 1024.0), before: None }),
    );
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let f = r.findings.iter().find(|f| f.check == "sqlite-wal").unwrap();
    assert_eq!(f.actionability, Actionability::Information);
    assert!(f.fix.as_ref().unwrap().sql.is_none());
    assert!(f.summary.contains("does not establish"));
}

#[test]
fn a_young_small_integer_range_is_not_near_exhaustion() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::MYSQL);
    s.push_sequence(SequenceCapacity {
        name: "items.id".into(),
        table: Some("items".into()),
        current: "10".into(),
        increment: "1".into(),
        minimum: "0".into(),
        maximum: "255".into(),
        cycles: false,
        allocated: true,
    });
    assert!(
        !{
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings
        .iter()
        .any(|f| f.check == "sequence-capacity")
    );
    s.sequences_mut().next().unwrap().current = "250".into();
    assert!(
        {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings
        .iter()
        .any(|f| f.check == "sequence-capacity")
    );
}

#[test]
fn dashboard_health_cannot_call_a_nearly_exhausted_identity_healthy() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::MSSQL);
    s.push_sequence(SequenceCapacity {
        name: "items.id".into(),
        table: Some("items".into()),
        current: "2147483646".into(),
        increment: "1".into(),
        minimum: "-2147483648".into(),
        maximum: "2147483647".into(),
        cycles: false,
        allocated: true,
    });
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let tile = d.tile(culprit_core::TileKey::Health).unwrap();
    assert_eq!(tile.status, culprit_core::TileStatus::Watch);
    assert!(tile.takeaway.contains("numeric limit"));
}

#[test]
fn shared_node_cpu_and_memory_do_not_become_database_pressure() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::YUGABYTE);
    s.pressure = Some(culprit_core::Pressure::default());
    culprit_core::facts::yugabyte::set_node_resources(
        &mut s,
        Some(culprit_yugabyte_portable::reports::NodeResources {
            source: culprit_model::LocalizedText::raw("shared native nodes"),
            observed_from: "2026-10-01T00:00:00Z".into(),
            observed_until: "2026-10-01T00:00:01Z".into(),
            nodes_expected: Some(1),
            partial: false,
            notes: vec![culprit_model::LocalizedText::raw("Shared with other databases")],
            nodes: vec![culprit_yugabyte_portable::reports::NodeResource {
                node: "resource-node".into(),
                available: true,
                cpu_user_fraction: Some(0.99),
                cpu_system_fraction: Some(0.01),
                host_memory_total_bytes: Some(1e9),
                host_memory_available_bytes: Some(1.0),
                host_memory_free_bytes: Some(0.0),
                process_memory: Some(culprit_yugabyte_portable::reports::ProcessMemory {
                    name: "TServer tracker".into(),
                    tracked_bytes: Some(1e9),
                    hard_limit: Some(culprit_yugabyte_portable::reports::MemoryLimit::Bytes(1e9)),
                    soft_limit: Some(culprit_yugabyte_portable::reports::MemoryLimit::Bytes(5e8)),
                }),
            }],
        }),
    );
    let report = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let dashboard = {
        let report: &culprit_core::Report = &report;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let tile = dashboard.tiles.iter().find(|t| t.key == culprit_core::TileKey::Health).unwrap();
    assert_eq!(tile.status, culprit_core::TileStatus::Info);
    assert!(tile.takeaway.contains("do not grade"));
    assert!(report.snapshot.pressure.as_ref().unwrap().signals.is_empty());
    culprit_core::facts::yugabyte::node_resources_mut(&mut s).unwrap().nodes[0].available = false;
    let dashboard = {
        let report: &culprit_core::Report = &{
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(
        dashboard.tiles.iter().find(|t| t.key == culprit_core::TileKey::Health).unwrap().status,
        culprit_core::TileStatus::Unavailable
    );
}

#[test]
fn native_terminations_keep_their_own_dates_and_never_become_workload_failure_rates() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::YUGABYTE);
    let query_id = s.queries()[0].id.clone();
    culprit_core::facts::yugabyte::set_termination_history(
        &mut s,
        Some(culprit_yugabyte_portable::reports::TerminationHistory {
            source: culprit_model::LocalizedText::raw("native retained buffer"),
            requested_start: "2026-10-01T00:00:00Z".into(),
            requested_end: "2026-10-08T00:00:00Z".into(),
            scope: culprit_model::workload::CounterScope::Node,
            nodes: vec!["recorded-node".into()],
            visibility: culprit_model::LocalizedText::raw("native login visibility"),
            partial: false,
            notes: vec![culprit_model::LocalizedText::raw("This buffer is not a general error log")],
            events: vec![culprit_yugabyte_portable::reports::QueryTermination {
                query_id: Some(query_id),
                node: Some("recorded-node".into()),
                started_at: Some("2026-10-02T00:00:00Z".into()),
                ended_at: "2026-10-02T00:00:01Z".into(),
                reason: culprit_yugabyte_portable::reports::TerminationReason::Sigkill,
            }],
        }),
    );
    let report = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let dashboard = {
        let report: &culprit_core::Report = &report;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let tile = dashboard.tiles.iter().find(|t| t.key == culprit_core::TileKey::Failures).unwrap();
    assert_eq!(tile.status, culprit_core::TileStatus::Info);
    assert!(tile.takeaway.contains("not a failure rate"));
    assert!(tile.detail.as_ref().unwrap().contains("2026-10-01T00:00:00Z"));
    assert!(!report.findings.iter().any(|f| f.check == "failing-query" || f.check == "logged-errors"));
    culprit_core::facts::yugabyte::termination_history_mut(&mut s).unwrap().events.clear();
    let dashboard = {
        let report: &culprit_core::Report = &{
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let tile = dashboard.tiles.iter().find(|t| t.key == culprit_core::TileKey::Failures).unwrap();
    assert_eq!(tile.status, culprit_core::TileStatus::Info);
    assert!(tile.takeaway.contains("ordinary SQL errors are not counted"));
    culprit_core::facts::yugabyte::set_termination_history(&mut s, None);
    s.sources.retain(|s| s.source != culprit_core::source_id::DOCDB_TERMINATIONS);
    s.sources.push(culprit_model::coverage::SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_core::source_id::DOCDB_TERMINATIONS)
            .expect("a valid source identifier"),
        state: culprit_model::coverage::SourceState::Unavailable,
        reason: Some(culprit_model::LocalizedText::raw("The native view was denied")),
    });
    let dashboard = {
        let report: &culprit_core::Report = &{
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let tile = dashboard.tiles.iter().find(|t| t.key == culprit_core::TileKey::Failures).unwrap();
    assert_eq!(tile.status, culprit_core::TileStatus::Unavailable);
    assert!(tile.detail.as_ref().unwrap().contains("native view was denied"));
}

#[test]
fn logs_with_observations_are_not_disabled_by_their_success_note() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::SQLITE);
    s.server.capabilities.push(culprit_model::Capability::QueryLog);
    s.notes.push(CollectorNote {
        collector: "query log".into(),
        message: culprit_model::LocalizedText::raw("Read structured error records"),
        table: None,
    });
    s.push_log_failure(LoggedFailure {
        query_id: "shape".into(),
        statement: "INSERT INTO items VALUES (?)".into(),
        code: "SQLITE_BUSY_SNAPSHOT".into(),
        count: 3.0,
        first_at: None,
        last_at: None,
    });
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let f = r.findings.iter().find(|f| f.check == "logged-errors").unwrap();
    assert_eq!(f.actionability, Actionability::Information);
    assert!(f.fix.as_ref().unwrap().summary.contains("complete transaction"));
}

#[test]
fn a_new_untimed_storage_error_cannot_inherit_an_old_successful_runs_history() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::SQLITE);
    s.server.capabilities.push(culprit_model::Capability::QueryLog);
    let mut w = snapshot(culprit_portable_roster::engine_ids::POSTGRES).workload.unwrap();
    w.queries.truncate(1);
    let q = &mut w.queries[0];
    q.id = "shape".into();
    q.executions = 1.0;
    q.first_seen = Some("2026-10-01T10:00:00Z".into());
    q.last_seen = q.first_seen.clone();
    q.plan = None;
    w.log = Some("JSON lines".into());
    s.workload = Some(w);
    s.push_log_failure(LoggedFailure {
        query_id: "shape".into(),
        statement: "INSERT INTO items VALUES (?)".into(),
        code: "SQLITE_CORRUPT".into(),
        count: 1.0,
        first_at: Some("2026-10-20T11:59:00Z".into()),
        last_at: Some("2026-10-20T11:59:00Z".into()),
    });
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let f = r.findings.iter().find(|f| f.check == "logged-errors").unwrap();
    assert_eq!(f.actionability, Actionability::NeedsAttention);
    assert!(!f.inactive);
    assert_eq!(
        {
            let report: &culprit_core::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::dashboard_in(
                report,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .tile(culprit_core::TileKey::Failures)
        .unwrap()
        .status,
        culprit_core::TileStatus::Watch
    );
}

// What logged-errors says, word for word, of every code it knows (dated, recent or not, and undated) and of one it
// doesn't: its messages come from locales/en.json.
#[test]
fn logged_errors_say_what_each_code_means_in_english() {
    assert_eq!(
        crate::check_analysis::info("logged-errors"),
        "SQL errors recorded by the application\n\
        Recognized error codes in structured query logs, including errors with no duration. Counts describe log records, not failed business requests or zero-cost executions."
    );
    let said = |code: &str, last_at: Option<&str>| {
        let mut s = snapshot(culprit_portable_roster::engine_ids::SQLITE);
        s.server.capabilities.push(culprit_model::Capability::QueryLog);
        s.push_log_failure(LoggedFailure {
            query_id: "shape".into(),
            statement: "INSERT INTO items VALUES (?)".into(),
            code: code.into(),
            count: 1_200.0,
            first_at: last_at.map(str::to_string),
            last_at: last_at.map(str::to_string),
        });
        let r = {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        crate::check_analysis::words(
            &r.snapshot.server.engine,
            r.findings.iter().find(|f| f.check == "logged-errors").expect("a logged error"),
        )
    };
    let (recent, old) = (Some("2026-10-20T11:59:00Z"), Some("2026-10-01T08:00:00Z"));
    let codes = [
        ("SQLITE_BUSY", None),
        ("SQLITE_LOCKED", old),
        ("SQLITE_BUSY_SNAPSHOT", recent),
        ("SQLITE_CONSTRAINT", None),
        ("SQLITE_FULL", recent),
        ("SQLITE_READONLY", None),
        ("SQLITE_IOERR", old),
        ("SQLITE_CORRUPT", recent),
        ("SQLITE_MISMATCH", None),
    ];
    assert_eq!(
        codes.map(|(code, at)| said(code, at)),
        [
            "SQLITE_BUSY appears in 1.2K application log records · Low · High\n\
                SQLite reported a conflicting connection or transaction. The caller may already retry successfully; these records do not establish failed user requests. These are records in the supplied log, which can include retries or duplicate logging. Their dates are unknown. Missing durations are not counted as instant executions.\n\
                impact: 1.2K logged records\n\
                metric: Code: SQLITE_BUSY\n\
                metric: Normalized statement: INSERT INTO items VALUES (?)\n\
                metric: Log records\n\
                fix: Inspect transaction duration and retry outcomes on the application's own connections. Keep write transactions short and serialize writers where appropriate. Set a suitable busy handler on each application connection; changing Culprit's connection does not change the app.\n\
                verify: Compare a fresh, dated log interval and application request/retry outcomes. Confirm the operation succeeds with its intended transaction semantics; old log records need not disappear.",
            "SQLITE_LOCKED appears in 1.2K application log records · Low · High\n\
                SQLite reported a conflict within the connection or a shared-cache connection. This differs from ordinary cross-connection SQLITE_BUSY and can require finishing an outstanding statement. These are records in the supplied log, which can include retries or duplicate logging. Latest dated record: 2026-10-01T08:00:00Z. Missing durations are not counted as instant executions.\n\
                impact: 1.2K logged records\n\
                metric: Code: SQLITE_LOCKED\n\
                metric: Normalized statement: INSERT INTO items VALUES (?)\n\
                metric: Log records\n\
                fix: Inspect open statements and cursors on the application's connection, schema changes and any shared-cache use. Finalize or reset the conflicting statement when correct. A longer busy timeout does not resolve SQLITE_LOCKED; preserve transaction semantics when retrying.\n\
                verify: Compare a fresh, dated log interval and application request/retry outcomes. Confirm the operation succeeds with its intended transaction semantics; old log records need not disappear.",
            "SQLITE_BUSY_SNAPSHOT appears in 1.2K application log records · Low · High\n\
                A read transaction could not upgrade its older WAL snapshot to a writer. Waiting longer cannot make that snapshot current. These are records in the supplied log, which can include retries or duplicate logging. Latest dated record: 2026-10-20T11:59:00Z. Missing durations are not counted as instant executions.\n\
                impact: 1.2K logged records\n\
                metric: Code: SQLITE_BUSY_SNAPSHOT\n\
                metric: Normalized statement: INSERT INTO items VALUES (?)\n\
                metric: Log records\n\
                fix: Roll back and retry the complete transaction with a fresh snapshot. If appropriate for its semantics, obtain the write transaction before reading (BEGIN IMMEDIATE). Do not retry only the failed statement inside the same obsolete snapshot.\n\
                verify: Compare a fresh, dated log interval and application request/retry outcomes. Confirm the operation succeeds with its intended transaction semantics; old log records need not disappear.",
            "SQLITE_CONSTRAINT appears in 1.2K application log records · Low · High\n\
                A constraint rejected an operation. Some applications deliberately use this for uniqueness or conflict handling. These are records in the supplied log, which can include retries or duplicate logging. Their dates are unknown. Missing durations are not counted as instant executions.\n\
                impact: 1.2K logged records\n\
                metric: Code: SQLITE_CONSTRAINT\n\
                metric: Normalized statement: INSERT INTO items VALUES (?)\n\
                metric: Log records\n\
                fix: Check the constraint and caller's intended conflict behavior. Keep integrity checks; verify the application handles expected conflicts correctly before changing SQL or the schema.\n\
                verify: Compare a fresh, dated log interval and application request/retry outcomes. Confirm the operation succeeds with its intended transaction semantics; old log records need not disappear.",
            "SQLITE_FULL appears in 1.2K application log records · Medium · High\n\
                SQLite could not extend storage because a database or filesystem limit was reached. This is an observed error, not a claim that the limit is still reached now. These are records in the supplied log, which can include retries or duplicate logging. Latest dated record: 2026-10-20T11:59:00Z. Missing durations are not counted as instant executions.\n\
                impact: 1.2K logged records\n\
                metric: Code: SQLITE_FULL\n\
                metric: Normalized statement: INSERT INTO items VALUES (?)\n\
                metric: Log records\n\
                fix: Check current filesystem headroom, database page limits and the application's storage quota. Restore capacity with the owner while preserving the database, WAL and a valid backup.\n\
                verify: Compare a fresh, dated log interval and application request/retry outcomes. Confirm the operation succeeds with its intended transaction semantics; old log records need not disappear.",
            "SQLITE_READONLY appears in 1.2K application log records · Low · High\n\
                The application's connection could not perform a write. Culprit's own read-only connection is separate. These are records in the supplied log, which can include retries or duplicate logging. Their dates are unknown. Missing durations are not counted as instant executions.\n\
                impact: 1.2K logged records\n\
                metric: Code: SQLITE_READONLY\n\
                metric: Normalized statement: INSERT INTO items VALUES (?)\n\
                metric: Log records\n\
                fix: Check the application's open mode, filesystem access and WAL/sidecar access using its own process identity. Preserve intended read-only deployments.\n\
                verify: Compare a fresh, dated log interval and application request/retry outcomes. Confirm the operation succeeds with its intended transaction semantics; old log records need not disappear.",
            "SQLITE_IOERR appears in 1.2K application log records · Low · High\n\
                The application recorded a storage or database-integrity error. The log alone cannot establish its extent or whether recovery succeeded. These are records in the supplied log, which can include retries or duplicate logging. Latest dated record: 2026-10-01T08:00:00Z. Missing durations are not counted as instant executions.\n\
                impact: 1.2K logged records\n\
                metric: Code: SQLITE_IOERR\n\
                metric: Normalized statement: INSERT INTO items VALUES (?)\n\
                metric: Log records\n\
                fix: Preserve the original files and logs. Investigate storage and restore/recovery options with the owner before any repair; use an appropriate backup and offline integrity investigation rather than rewriting the live file.\n\
                verify: Compare a fresh, dated log interval and application request/retry outcomes. Confirm the operation succeeds with its intended transaction semantics; old log records need not disappear.",
            "SQLITE_CORRUPT appears in 1.2K application log records · Medium · High\n\
                The application recorded a storage or database-integrity error. The log alone cannot establish its extent or whether recovery succeeded. These are records in the supplied log, which can include retries or duplicate logging. Latest dated record: 2026-10-20T11:59:00Z. Missing durations are not counted as instant executions.\n\
                impact: 1.2K logged records\n\
                metric: Code: SQLITE_CORRUPT\n\
                metric: Normalized statement: INSERT INTO items VALUES (?)\n\
                metric: Log records\n\
                fix: Preserve the original files and logs. Investigate storage and restore/recovery options with the owner before any repair; use an appropriate backup and offline integrity investigation rather than rewriting the live file.\n\
                verify: Compare a fresh, dated log interval and application request/retry outcomes. Confirm the operation succeeds with its intended transaction semantics; old log records need not disappear.",
            "SQLITE_MISMATCH appears in 1.2K application log records · Low · High\n\
                The log records a SQL error whose detailed code is not recognized. Its raw message and values were not retained. These are records in the supplied log, which can include retries or duplicate logging. Their dates are unknown. Missing durations are not counted as instant executions.\n\
                impact: 1.2K logged records\n\
                metric: Code: SQLITE_MISMATCH\n\
                metric: Normalized statement: INSERT INTO items VALUES (?)\n\
                metric: Log records\n\
                fix: Inspect the original error in the application's log, its transaction context and retry outcome. Measure a representative successful execution separately when timing is missing.\n\
                verify: Compare a fresh, dated log interval and application request/retry outcomes. Confirm the operation succeeds with its intended transaction semantics; old log records need not disappear.",
        ]
    );
}

#[test]
fn catalog_only_holds_do_not_explain_application_dead_rows() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::POSTGRES);
    super::native_inputs::replication_slot(
        &mut s,
        include_str!("inputs/catalog-retainer.json"),
        culprit_model::resources::OpenTransaction {
            session: "decoder".into(),
            holder: culprit_model::resources::CleanupHolder::ReplicationSlot,
            xid_age: Some(150_000_000.0),
            catalog_only: true,
            ..Default::default()
        },
    );
    for table in &mut s.tables {
        table.rows = Some(100_000.0);
        table.dead_rows = Some(1_000_000.0);
        table.last_vacuum = Some("2026-10-20T11:45:00Z".into());
    }
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let f = r.findings.iter().find(|f| f.check == "held-cleanup").unwrap();
    assert!(f.title.contains("system-catalog cleanup"));
    for f in r.findings.iter().filter(|f| f.check == "dead-rows") {
        assert!(!f.summary.contains("Cleanup retainers were observed"));
        assert!(f.fix.as_ref().unwrap().sql.is_none());
    }
}

#[test]
fn new_errors_need_a_comparison_within_the_selected_window() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::POSTGRES);
    s.options = Some(culprit_model::snapshot_options::SnapshotOptions::default().with_window_minutes(60).unwrap());
    s.push_counter(OperationalCounter {
        kind: OperationalCounterKind::SubscriptionApplyErrors,
        subject: "feed".into(),
        scope: FileScope::Database,
        count: 100.0,
        since: Some("2026-10-01T00:00:00Z".into()),
        last_event_at: None,
        before: Some(CounterReading { at: "2026-10-20T10:00:00Z".into(), count: 50.0, reference: None }),
    });
    let r = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(
        r.findings.iter().find(|f| f.check == "operational-errors").unwrap().actionability,
        Actionability::Information
    );
    s.counters_mut().next().unwrap().before.as_mut().unwrap().at = "2026-10-20T11:15:00Z".into();
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(
        r.findings.iter().find(|f| f.check == "operational-errors").unwrap().actionability,
        Actionability::NeedsAttention
    );
}
