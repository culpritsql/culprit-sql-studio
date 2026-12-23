use super::{
    QueryStat, Severity, Snapshot, counter_days, counter_days_for_rate, counter_rate_per_day,
    counter_rate_per_day_since, counters_may_be_reset, find_lock_holder_in, log_next_waits, runs_of, runs_of_all,
    runs_phrase, scans_sentence, setting_change, statement_runs, watched_days,
};
use culprit_check_kit::settings::days_between;
use culprit_check_kit::workload_finding::{amount_severity_of, query_cost, severity_for_time_of};
use culprit_check_kit::{
    settings::parse_epoch_seconds,
    statement_handle::{Handle, mentions_word, statement_handle_of},
};
use culprit_model::Capability;
use culprit_model::t;
use culprit_mssql::statistics_maintenance_table;

fn sql_server_rules() -> &'static culprit_check_kit::engine_policy::PlanAnalysisPolicy {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    crate::engines::builtin_analysis_policies().plan_for_engine(owner)
}

#[test]
fn a_counter_rate_requires_its_own_valid_epoch_and_enough_observation_time() {
    use culprit_model::time::ResetMarker;
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.taken_at = "2026-10-11T12:00:00Z".into();
    snapshot.server.started_at = Some("2026-10-01T00:00:00Z".into());
    for reset in [
        ResetMarker::Unknown,
        ResetMarker::Generation("epoch-1".into()),
        ResetMarker::At("invalid".into()),
        ResetMarker::At("2026-10-11T13:00:00Z".into()),
        ResetMarker::At(snapshot.taken_at.clone()),
        ResetMarker::At("2026-10-11T11:30:00Z".into()),
    ] {
        assert_eq!(counter_rate_per_day_since(&snapshot, 12.0, &reset), None, "{reset:?}");
    }
    let reset = ResetMarker::At("2026-10-11T00:00:00Z".into());
    assert_eq!(counter_rate_per_day_since(&snapshot, 12.0, &reset), Some(24.0));
    for total in [-1.0, f64::NAN, f64::INFINITY] {
        assert_eq!(counter_rate_per_day_since(&snapshot, total, &reset), None);
    }
}

#[test]
fn metadata_startup_never_supplies_a_missing_counter_age_on_any_engine() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.taken_at = "2026-10-11T12:00:00Z".into();
    snapshot.server.started_at = Some("2026-01-01T00:00:00Z".into());
    for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
        snapshot.server.engine = engine.clone();
        snapshot.pressure = None;
        assert_eq!(counter_days(&snapshot), None, "{engine:?}: no counter source");
        snapshot.pressure = Some(crate::Pressure::default());
        assert_eq!(counter_days(&snapshot), None, "{engine:?}: no source-owned age");
        assert_eq!(counter_rate_per_day(&snapshot, 340.0), None, "{engine:?}");
    }
}

#[test]
fn only_explicit_finite_nonnegative_counter_ages_can_supply_a_lifetime() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.server.started_at = Some("2026-01-01T00:00:00Z".into());
    for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
        snapshot.server.engine = engine.clone();
        for hours in [0.0, 0.5, 1.0, 24.0, 240.0] {
            snapshot.pressure.get_or_insert_with(Default::default).uptime_hours = Some(hours);
            assert_eq!(counter_days(&snapshot), Some(hours / 24.0), "{engine:?}: {hours}");
            assert_eq!(counter_days_for_rate(&snapshot).is_some(), hours >= 1.0, "{engine:?}: {hours}");
        }
        for hours in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
            snapshot.pressure.as_mut().unwrap().uptime_hours = Some(hours);
            assert_eq!(counter_days(&snapshot), None, "{engine:?}: {hours}");
            assert_eq!(counter_rate_per_day(&snapshot, 340.0), None, "{engine:?}: {hours}");
        }
    }
}

#[test]
fn old_server_metadata_cannot_authorize_a_counter_rate_or_a_week_of_absence() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.taken_at = "2026-10-11T12:00:00Z".into();
    snapshot.server.started_at = Some("2026-01-01T00:00:00Z".into());
    snapshot.set_index_usage_scope(Some(culprit_model::catalog::IndexUsageScope::AllReadMembers));
    snapshot.pressure.get_or_insert_with(Default::default).uptime_hours = Some(240.0);
    assert_eq!(counter_rate_per_day(&snapshot, 340.0), Some(34.0));
    assert!(crate::analysis::indexes::watched_long_enough(&snapshot));
    assert!(matches!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::evidence::assess_in(
                &[culprit_check_kit::evidence::requirements::Requirement::IndexHistory],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        culprit_model::check_evidence::CheckEvidence::Available
    ));

    snapshot.pressure.as_mut().unwrap().uptime_hours = None;
    assert_eq!(counter_rate_per_day(&snapshot, 340.0), None);
    assert_eq!(watched_days(&snapshot), None);
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::since_phrase_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        "in the recorded counters"
    );
    assert_ne!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::since_phrase_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        t!("support.since.restart")
    );
    assert_ne!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::since_phrase_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        t!("support.since.reset")
    );
    assert!(!crate::analysis::indexes::watched_long_enough(&snapshot));
    assert!(matches!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::evidence::assess_in(
                &[culprit_check_kit::evidence::requirements::Requirement::IndexHistory],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        culprit_model::check_evidence::CheckEvidence::Insufficient(_)
    ));
}

/// Names and statements come from the database in any script: every text helper slices only at character
/// boundaries, so none of them can panic on a scan.
#[test]
fn text_helpers_never_panic_on_non_ascii() {
    let texts = [
        "SELECT * FROM [dbo].[Bestellungen_Übersicht] AS b JOIN İstanbul_şube s ON s.id = b.id WHERE b.ñ = N'ç' AND b.x::text LIKE 'é%'",
        "UPDATE 顧客 SET 名前 = @p1 WHERE ид = @p2",
        "INSERT INTO `tábla` (`ő`) VALUES (?)",
        "CALL `prøcédure`(?)",
        "ǅ İ ß ﬁ 𝔘 :: AS İ AND ǅ",
        "",
    ];
    for text in texts {
        let _ = mentions_word(text, "i̇stanbul_şube");
        let _ = mentions_word(text, "ß");
        let _ = culprit_check_kit::predicate_columns::predicate_columns(text);
        let _ = parse_epoch_seconds(text);
        let _ = parse_epoch_seconds("2026-10-14T08:54:29+İ");
        // Out-of-range parts from a hostile saved report: no overflow, just not a time.
        assert_eq!(parse_epoch_seconds("9223372036854775807-12-31T00:00:00Z"), None);
        assert_eq!(parse_epoch_seconds("2026-9223372036854775807-01T00:00:00Z"), None);
        assert_eq!(parse_epoch_seconds("2026-10-14Tinf:00:00Z"), None);
        assert!(parse_epoch_seconds("2026-10-14T08:54:29Z").is_some());
        let mut q =
            crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL).queries()[0].clone();
        q.text = text.into();
        let _ = sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words();
    }
    let server = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES).server;
    let _ = setting_change(&server, "work_mem", "64MB ünï");
}

// The aptabase readings: random_page_cost can be set for one database, which RDS allows at once and without a
// custom parameter group; the parameter group re-plans every database on the instance. Settings only a superuser
// sets per database (track_io_timing), and those that are the server's alone (pg_stat_statements.max), stay the
// platform's.
#[test]
fn a_per_database_setting_is_set_for_this_database_first_on_a_managed_server() {
    let mut server = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES).server;
    let roster = culprit_portable_roster::builtin_roster();
    let profile = crate::test_support::engine(&roster, &server.engine).spec();
    let rendered =
        |change: &culprit_model::SettingChange| crate::test_support::granted_advice(profile, change.sql.as_ref());
    {
        let server = &mut server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::AmazonRds), owner).unwrap()
    };
    let change = setting_change(&server, "random_page_cost", "1.1");
    assert_eq!(rendered(&change).as_deref(), Some("ALTER DATABASE demo SET random_page_cost = 1.1;"));
    assert!(change.how.starts_with("Set random_page_cost to 1.1 for this database only"), "{}", change.how);
    assert!(change.how.contains("sessions that connect after the change use it"), "{}", change.how);
    assert!(change.how.ends_with("set it in the instance's DB parameter group."), "{}", change.how);
    for name in ["track_io_timing", "pg_stat_statements.max", "autovacuum"] {
        let change = setting_change(&server, name, "on");
        assert!(change.sql.is_none() && change.how.contains("DB parameter group"), "{name}: {}", change.how);
    }
    // A name that needs quoting is quoted.
    server.database = "Shop-EU".into();
    let change = setting_change(&server, "work_mem", "64MB");
    assert_eq!(rendered(&change).as_deref(), Some("ALTER DATABASE \"Shop-EU\" SET work_mem = '64MB';"));
    // A server you run takes ALTER SYSTEM, as before; MySQL keeps no settings per database.
    {
        let server = &mut server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(None, owner).unwrap()
    };
    let change = setting_change(&server, "random_page_cost", "1.1");
    assert!(rendered(&change).unwrap().starts_with("ALTER SYSTEM SET random_page_cost = 1.1;"));
    let mut mysql = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL).server;
    {
        let server = &mut mysql;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::AmazonRds), owner).unwrap()
    };
    let change = setting_change(&mysql, "sort_buffer_size", "4194304");
    assert!(change.sql.is_none() && change.how.contains("DB parameter group"), "{}", change.how);
}

// Theme A's note on missing-index: a request's grade took the statements' share over Culprit's scans with the time
// their totals hold. A share is graded on the basis it is on: over the scans, the amount a day it is of what the
// database ran in them.
#[test]
fn a_share_over_the_scans_is_graded_on_their_amount_not_the_totals() {
    let path = format!("{}/../../fixtures/postgres-demo.json", env!("CARGO_MANIFEST_DIR"));
    let mut s: Snapshot = serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("snapshot");
    let w = s.workload.as_mut().expect("workload");
    // 40 days of totals; 36 hours of scans, in which the database ran 10 s a 12-hour step and the statement 3 s.
    (w.window_start, w.window_hours) = (Some("2026-09-01T11:54:21Z".into()), Some(960.0));
    w.timeline = Some(
        serde_json::from_value(serde_json::json!({
            "source": "scans",
            "starts": ["2026-10-10T00:00:00Z", "2026-10-10T12:00:00Z", "2026-10-11T00:00:00Z"],
            "end": "2026-10-11T12:00:00Z",
            "time_ms": [10000.0, 10000.0, 10000.0],
            "executions": [5000.0, 5000.0, 5000.0]
        }))
        .expect("timeline"),
    );
    let q = &mut w.queries[0];
    q.trend = Some(culprit_model::workload::QueryTrend {
        time_ms: vec![Some(3_000.0); 3],
        executions: vec![Some(10.0); 3],
        ..Default::default()
    });
    // Its totals: 1,000 runs of a minute since the reset, 25 minutes a day and 30% of the database's.
    (q.executions, q.mean_time_ms, q.total_time_ms) = (1_000.0, 60_000.0, 60_000_000.0);
    w.total_time_ms = 200_000_000.0;
    let q = s.workload.as_ref().unwrap().queries[0].clone();
    assert!(s.workload.as_ref().unwrap().scans_of(&q).is_some_and(|s| !s.is_recent(&q)));
    // 30% of the scans' time is 6 s a day of a database that ran 20 s a day in them: Low, however much time the
    // totals hold; the totals' time beside the scans' share made it High.
    assert_eq!(
        culprit_check_kit::workload_finding::severity_for_statement_share(s.workload.as_ref().unwrap(), &[&q], 0.3),
        Severity::Low
    );
    assert_eq!(amount_severity_of(s.workload.as_ref(), &[&q], 0.3), Severity::Low);
    assert_eq!(severity_for_time_of(s.workload.as_ref(), &[&q], q.total_time_ms, 0.3), Severity::High, "the old mix");
    // Without the scans, the totals are the basis of both.
    let mut totals = s.clone();
    totals.workload.as_mut().unwrap().timeline = None;
    assert_eq!(
        culprit_check_kit::workload_finding::severity_for_statement_share(
            totals.workload.as_ref().unwrap(),
            &[&q],
            0.3
        ),
        Severity::High
    );
}

// D's open gap (MY-5): performance_schema's table counters start over with its statements, so "no writes" waits a
// week of the digests' own counting, however long the server has been up; then it is said as counted.
#[test]
fn no_writes_on_counters_that_may_be_reset_waits_a_week_of_their_own() {
    let path = format!("{}/../../fixtures/mysql-demo.json", env!("CARGO_MANIFEST_DIR"));
    let mut s: Snapshot = serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("snapshot");
    let taken = parse_epoch_seconds(&s.taken_at).expect("taken_at");
    s.server.started_at = Some(culprit_model::format::iso_from_epoch(taken - 10.0 * 86_400.0));
    s.pressure.get_or_insert_with(Default::default).uptime_hours = Some(240.0);
    let digests = |s: &mut Snapshot, days: f64| {
        let w = s.workload.as_mut().expect("workload");
        w.window_start = Some(culprit_model::format::iso_from_epoch(taken - days * 86_400.0));
        w.window_hours = Some(days * 24.0);
    };
    digests(&mut s, 2.0);
    assert!(counters_may_be_reset(&s) && watched_days(&s) == Some(2.0));
    let cost = crate::analysis::indexes::write_cost(&s, "shop", "orders").expect("a cost");
    assert!(cost.contains("in what its counters cover, which may be short"), "{cost}");
    digests(&mut s, 8.0);
    let cost = crate::analysis::indexes::write_cost(&s, "shop", "orders").expect("a cost");
    assert_eq!(
        cost,
        "shop.orders received no writes since the server started or its performance_schema counters were last \
         reset, so this index would cost next to nothing to maintain."
    );
}

#[test]
fn usage_windows_say_how_long_the_server_has_been_up() {
    let mut s = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    s.taken_at = "2026-10-11T17:05:00Z".into();
    let mut at = |started: &str| {
        s.server.started_at = Some(started.into());
        s.pressure.get_or_insert_with(Default::default).uptime_hours =
            Some(days_between(started, &s.taken_at).expect("controlled counter lifetime") * 24.0);
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::since_phrase_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
    };
    assert_eq!(at("2026-10-11T16:49:00Z"), "in the 16 minutes since the server last restarted");
    assert_eq!(at("2026-10-11T16:05:00Z"), "in the hour since the server last restarted");
    assert_eq!(at("2026-10-11T12:05:00Z"), "in the 5 hours since the server last restarted");
    assert_eq!(at("2026-10-01T17:05:00Z"), "in the 10 days since the server last restarted");
    // A staging SQL Server reading: 9.51 days of counters were "the 10 days", more than they counted.
    assert_eq!(at("2026-10-02T04:50:36Z"), "in the 9.5 days since the server last restarted");
    assert_eq!(at("2026-10-02T05:05:00Z"), "in the 9.5 days since the server last restarted");
    assert_eq!(at("2026-10-09T17:05:00Z"), "in the 2 days since the server last restarted");
    assert_eq!(at("2026-09-28T23:53:00Z"), "in the 12 days since the server last restarted");
}

#[test]
fn postgres_counters_that_outlived_a_restart_say_so() {
    // The server restarted 5 hours ago, but its statistics were last reset 10.9 hours ago and survived.
    let mut s = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    s.taken_at = "2026-10-11T17:00:00Z".into();
    s.server.started_at = Some("2026-10-11T12:00:00Z".into());
    s.pressure = Some(crate::Pressure {
        base: culprit_model::resources::Pressure { uptime_hours: Some(10.9), ..Default::default() },
        ..Default::default()
    });
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::since_phrase_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        "in the 11 hours since its statistics were last reset"
    );
    assert!((counter_days(&s).unwrap() * 24.0 - 10.9).abs() < 1e-9);
    // Counters as old as the server: a restart, as before.
    s.pressure = Some(crate::Pressure {
        base: culprit_model::resources::Pressure { uptime_hours: Some(5.0), ..Default::default() },
        ..Default::default()
    });
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::since_phrase_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        "in the 5 hours since the server last restarted"
    );
}

#[test]
fn counts_are_per_day_only_over_a_day_of_counters() {
    let mut s = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    s.taken_at = "2026-10-11T17:05:00Z".into();
    s.pressure = Some(crate::Pressure {
        base: culprit_model::resources::Pressure { uptime_hours: Some(5.0), ..Default::default() },
        ..Default::default()
    });
    s.server.started_at = Some("2026-10-11T12:05:00Z".into());
    let days = counter_days(&s).unwrap();
    // 5 hours: what was counted, not "~1.6K times a day".
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::how_many_in(
                snapshot,
                340.0,
                days,
                culprit_model::key!("common.noun.time"),
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        "340 times in the 5 hours since the server last restarted"
    );
    s.server.started_at = Some("2026-10-09T17:05:00Z".into());
    s.pressure.as_mut().unwrap().uptime_hours = Some(48.0);
    let days = counter_days(&s).unwrap();
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::how_many_in(
                snapshot,
                340.0,
                days,
                culprit_model::key!("common.noun.time"),
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        "about 170 times a day"
    );
}

#[test]
fn system_schema_reads_are_monitoring_on_every_engine() {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    let is_monitoring_text = |text| owner.spec().is_monitoring_text(text);
    assert!(is_monitoring_text(
        "SELECT `EVENT_NAME` FROM `performance_schema` . `events_waits_summary_global_by_event_name`"
    ));
    assert!(is_monitoring_text("SELECT * FROM mysql.slow_log WHERE db = ?"));
    assert!(is_monitoring_text("SELECT * FROM sys.innodb_lock_waits"));
    assert!(is_monitoring_text("SELECT * FROM `information_schema` . `TABLES`"));
    assert!(!is_monitoring_text("SELECT `id` FROM `orders` WHERE `customer_id` = ?"));
    assert!(!is_monitoring_text("SELECT analysis.id FROM analysis WHERE mysqlish = 1"));
}

#[test]
fn write_targets_keep_the_alias_catalog_and_the_original_quoted_parts() {
    use culprit_model::sql::write_relation_for_grammar;
    let roster = culprit_portable_roster::builtin_roster();
    let sql_server = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar();
    let target = write_relation_for_grammar(
        "UPDATE TOP (10) o SET [quantity] = 4 FROM [other].[shop].[order.items] AS o",
        sql_server,
    )
    .unwrap();
    assert_eq!(target.qualified_parts().unwrap(), ["other", "shop", "order.items"]);
    for statement in [
        "UPDATE o SET n = 1 FROM db.shop.orders o JOIN db.dbo.orders o ON o.id = 1",
        "UPDATE [server].[other].[shop].[orders] SET n = 1",
        "UPDATE a SET n = 1; UPDATE b SET n = 2",
        "INSERT INTO [shop]. VALUES (1)",
    ] {
        assert!(write_relation_for_grammar(statement, sql_server).is_none(), "{statement}");
    }
    let quoted = write_relation_for_grammar("INSERT INTO [shop].[VALUES] VALUES (1)", sql_server).unwrap();
    assert_eq!(quoted.qualified_parts().unwrap(), ["shop", "VALUES"]);
    let postgres = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap().grammar();
    let target = write_relation_for_grammar(r#"UPDATE Public . "Odd.Orders" SET price = $1"#, postgres).unwrap();
    assert_eq!(target.qualified_parts().unwrap(), ["public", "Odd.Orders"]);
}

#[test]
fn catalog_queries_are_excluded_only_by_the_engine_that_owns_their_names() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let workload = snapshot.workload.as_mut().unwrap();
    workload.queries.truncate(1);
    workload.queries[0].plan = None;
    for (sql, owners) in [
        ("SELECT * FROM sys.objects", &["mssql", "mysql"][..]),
        ("SELECT * FROM [sys].[dm_exec_requests]", &["mssql"]),
        ("SELECT * FROM pg_catalog.pg_class", &["postgres", "yugabyte"]),
        ("SELECT * FROM pg_stat_activity", &["postgres", "yugabyte"]),
        ("SELECT pg_stat_reset()", &["postgres", "yugabyte"]),
        ("SELECT pg_stat_statements_reset();", &["postgres", "yugabyte"]),
        ("SELECT * FROM performance_schema.events_statements_current", &["mysql"]),
        ("SELECT * FROM sqlite_schema", &["sqlite"]),
        ("/* inspect */ PRAGMA table_info(users)", &["sqlite"]),
        ("SELECT sqlite_version()", &["sqlite"]),
    ] {
        snapshot.workload.as_mut().unwrap().queries[0].text = sql.into();
        for owner in roster.engines() {
            let admitted =
                culprit_check_kit::statement_handle::indexed_app_queries(snapshot.queries(), owner.spec()).count();
            assert_eq!(admitted, usize::from(!owners.contains(&owner.id().as_str())), "{sql} on {}", owner.id());
        }
    }
}

#[test]
fn application_reads_survive_catalog_literals_aliases_and_mixed_statements() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let owner = crate::analysis::test_engine_access(&snapshot);
    let workload = snapshot.workload.as_mut().unwrap();
    workload.queries.truncate(1);
    workload.queries[0].plan = None;
    for text in [
        "SELECT 'pg_catalog.pg_class' FROM products",
        "SELECT 1 /* pg_stat_activity */",
        "SELECT 1 AS pg_stat_activity",
        "SELECT pg_stat_reset() FROM products",
        "SELECT pg_stat_statements_reset(); SELECT * FROM products",
        "SELECT pg_stat_reset_customer()",
        "SELECT * FROM pg_stat_activity JOIN products p ON true",
        "SELECT * FROM pg_catalog.pg_class, shop.products",
        "SELECT * FROM pg_catalog.pg_class x JOIN pg_class y ON true, products",
        "SELECT * FROM pg_catalog.pg_class WHERE EXISTS (SELECT 1 FROM shop.products)",
        "SELECT * FROM pg_catalog.pg_class UNION ALL SELECT * FROM orders",
        "WITH pg_class AS (SELECT * FROM shop.products) SELECT * FROM pg_class",
        "SELECT * FROM pg_catalog.pg_class; SELECT * FROM products",
        "SELECT * FROM not_pg_stat_activity",
        "SELECT * FROM public.pg_stat_activity",
        "SELECT * FROM pg_catalog.pg_class JOIN (SELECT * FROM products) p ON true",
        "SELECT * FROM pg_class JOIN",
        r#"SELECT * FROM "PG_STAT_ACTIVITY""#,
        "SELECT * FROM pg_stat_activity WHERE x='unterminated",
    ] {
        snapshot.workload.as_mut().unwrap().queries[0].text = text.into();
        assert_eq!(crate::analysis::support::app_queries_in(&snapshot, owner).count(), 1, "{text}");
    }
}

#[test]
fn application_positions_belong_to_the_admitted_scan_and_keep_the_original_queries() {
    let owner = culprit_portable_roster::engine_ids::POSTGRES;
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&owner)).unwrap();
    let mut snapshot = crate::analysis::waits::snapshot_with(owner);
    let workload = snapshot.workload.as_mut().unwrap();
    workload.queries.truncate(4);
    for (index, query) in workload.queries.iter_mut().enumerate() {
        query.text = if index % 2 == 0 { "SELECT * FROM pg_class" } else { "SELECT 'pg_class' FROM products" }.into();
    }
    let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let supplied = culprit_check_kit::Contributions::default();
    let scan = inputs.scan(&supplied).unwrap();
    let ids = || scan.application_queries().map(|(position, query)| (position, query.id.as_str())).collect::<Vec<_>>();
    let original = snapshot.queries();
    let expected = [(1, original[1].id.as_str()), (3, original[3].id.as_str())];
    assert_eq!(scan.application_queries().next().map(|(index, query)| (index, query.id.as_str())), Some(expected[0]));
    assert_eq!(ids(), expected);
    assert_eq!(scan.base().queries().len(), 4);

    let origin = crate::analysis::portable::scan_origin(source, scan.base());
    let readings = |position| {
        culprit_check_kit::Contributed::new(
            origin.clone(),
            std::collections::BTreeMap::from([(1usize, 7u32), (position, 12)]),
        )
    };
    assert_eq!(scan.statement_contributions(&readings(3)).unwrap()[&3], 12);
    assert!(scan.statement_contributions(&readings(2)).is_err(), "a monitoring query is not application evidence");
    assert!(scan.statement_contributions(&readings(4)).is_err(), "a late out-of-range record invalidates the batch");
    let foreign = culprit_check_kit::Contributed::new(
        culprit_model::SectionProvenance { scan_id: Some("another-scan".into()), ..origin },
        std::collections::BTreeMap::from([(1usize, 7u32)]),
    );
    assert!(scan.statement_contributions(&foreign).is_err());
}

#[test]
fn application_selection_keeps_the_native_or_admitted_detached_grammar_at_each_position() {
    use culprit_portable_roster::engine_ids::{MYSQL, POSTGRES};

    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot = crate::analysis::waits::snapshot_with(POSTGRES);
    let workload = snapshot.workload.as_mut().unwrap();
    let original = workload.queries.iter().find_map(|query| query.plan.as_ref()).unwrap();
    let foreign = crate::analysis::plan_fixture::for_owner(original, MYSQL);
    workload.queries.truncate(3);
    for (index, query) in workload.queries.iter_mut().enumerate() {
        query.text = if index == 2 { "SELECT id FROM jobs" } else { "SELECT * FROM pg_class" }.into();
        query.plan = (index == 1).then(|| foreign.clone());
    }
    let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let supplied = culprit_check_kit::Contributions::default();
    let scan = inputs.scan(&supplied).unwrap();
    let plans = source.plans();
    assert!(scan.application_query_profile(0, plans).is_none());
    assert_eq!(scan.application_query_profile(1, plans).unwrap().id, &MYSQL);
    assert_eq!(scan.application_query_profile(2, plans).unwrap().id, &POSTGRES);
    assert!(scan.application_query_profile(3, plans).is_none());
    let local = culprit_portable_roster::builtin_subset(&[POSTGRES]).unwrap();
    assert!(scan.application_query_profile(1, culprit_model::CheckPlans::new(&local)).is_none());
    assert_eq!(scan.application_queries().map(|(index, _)| index).collect::<Vec<_>>(), [2]);
}

#[test]
fn native_internal_catalog_reads_are_not_application_queries() {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/yugabyte-demo.json")).unwrap();
    let workload = s.workload.as_mut().unwrap();
    let mut catalog = workload.queries[0].clone();
    catalog.id = "internal-catalog-read".into();
    catalog.text = "SELECT c.reltuples, o.option_name FROM pg_class c LEFT JOIN LATERAL pg_options_to_table(c.reloptions) o ON true".into();
    catalog.plan = None;
    workload.queries = vec![catalog];
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::app_queries_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .count(),
        0
    );
    s.workload.as_mut().unwrap().queries[0].text = "SELECT 'pg_class', pg_class_hint FROM public.orders".into();
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::app_queries_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .count(),
        1
    );
    s.workload.as_mut().unwrap().queries[0].text = "SELECT * FROM public.pg_class".into();
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::app_queries_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .count(),
        1
    );
    s.workload.as_mut().unwrap().queries[0].text = "SELECT 'pg_class' FROM \"PG_CLASS\"".into();
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::app_queries_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .count(),
        1
    );
    s.server.engine = culprit_portable_roster::engine_ids::MSSQL;
    s.workload.as_mut().unwrap().queries[0].text = "SELECT * FROM pg_class".into();
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::app_queries_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .count(),
        1
    );
}

#[test]
fn query_handles() {
    let mut q = sample();
    q.text = "SELECT TOP 10 * FROM [dbo].[Orders] WHERE x = @p1".into();
    assert_eq!(sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words(), "a read from Orders");
    q.text = "UPDATE dbo.Users SET a = 1".into();
    assert_eq!(sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words(), "an update of Users");
    q.text = "UPDATE STATISTICS dbo.[Orders] WITH SAMPLE 100 PERCENT".into();
    assert_eq!(
        sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words(),
        "a statistics refresh on Orders"
    );
    q.text = "UPDATE\nSTATISTICS dbo.[Orders]".into();
    assert_eq!(
        sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words(),
        "a statistics refresh on Orders"
    );
    q.text = "(@P1 int) UPDATE STATISTICS dbo.[Orders]".into();
    assert_eq!(
        sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words(),
        "a statistics refresh on Orders"
    );
    assert!(statistics_maintenance_table("UPDATE dbo.Statistics SET value = 1").is_none());
    assert!(statistics_maintenance_table("UPDATE statistics_log SET value = 1").is_none());
    assert!(statistics_maintenance_table("UPDATE statistics SET value = 1").is_none());
    assert!(statistics_maintenance_table("UPDATE statistics s SET value = 1").is_none());
    assert!(statistics_maintenance_table("UPDATE statistics AS s SET value = 1").is_none());
    q.text = "UPDATE TOP (1000) dbo.[Orders] SET state = 1".into();
    assert_eq!(sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words(), "an update of Orders");
    q.text = "UPDATE TOP (@limit) dbo.[Orders] SET state = 1".into();
    assert_eq!(sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words(), "an update of Orders");
    q.text = "UPDATE TOP 10 PERCENT dbo.[Orders] SET state = 1".into();
    assert_eq!(sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words(), "an update of Orders");
    q.text = "UPDATE top100 SET state = 1".into();
    assert_eq!(sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words(), "an update of top100");
}

pub(crate) fn sample() -> QueryStat {
    QueryStat {
        recompile_on_execution: None,
        native_identity: None,
        native_plan_identity: None,
        plan_history: None,
        variant_family: None,
        resolved_write_target: None,
        requests: None,
        id: "1".into(),
        query_hash: None,
        text: String::new(),
        parameters: None,
        object_name: None,
        executions: 1.0,
        total_time_ms: 1.0,
        mean_time_ms: 1.0,
        max_time_ms: None,
        stddev_time_ms: None,
        cpu_time_ms: None,
        rows: None,
        logical_reads: None,
        physical_reads: None,
        temporary_work: None,
        first_seen: None,
        last_seen: None,
        plans: Vec::new(),
        plan: None,
        waits: Vec::new(),
        waits_coverage: None,
        trend: None,
        spread: None,
        costs: None,
        rows_affected: None,
        plan_id: None,
    }
}

#[test]
fn mysql_online_ddl_options_are_space_separated() {
    // `ALGORITHM=INPLACE, LOCK=NONE` is ERROR 1064 in CREATE/DROP INDEX on MySQL and MariaDB: index options don't
    // take commas (only ALTER TABLE's clauses do).
    // MariaDB's DROP INDEX has no such options at all, so the drop goes through ALTER TABLE (whose clauses do).
    let engine_id = culprit_portable_roster::engine_ids::MYSQL;
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
    let spec = roster.require(&engine_id).unwrap().spec();
    let drop = spec.dialect().drop_index_advice("shop", "orders", "ix_orders_status");
    assert_eq!(
        crate::test_support::granted_advice(spec, drop.as_ref()).as_deref(),
        Some("ALTER TABLE `shop`.`orders` DROP INDEX `ix_orders_status`, ALGORITHM=INPLACE, LOCK=NONE;")
    );
}

// A value that follows the word FROM in a literal or in a comment would be shown to everybody as a table.
#[test]
fn a_table_is_never_named_after_a_value() {
    use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE};

    let roster = culprit_portable_roster::builtin_roster();
    let words = |engine: &culprit_model::EngineId, text: &str| {
        let owner = roster.require(engine).unwrap();
        crate::engines::builtin_analysis_policies()
            .plan_for_engine(owner)
            .statement_handle_of(text, owner.grammar())
            .words()
    };
    for engine in [MSSQL, POSTGRES, YUGABYTE, MYSQL, SQLITE, CLICKHOUSE] {
        for (text, name) in [
            ("SELECT id\nFROM orders\nWHERE note = 'gift from alice'", "a read from orders"),
            ("SELECT /* sent from alice */ id FROM orders", "a read from orders"),
            ("SELECT id -- sent from alice\nFROM orders", "a read from orders"),
            ("SELECT 'gift from alice' AS note FROM orders", "a read from orders"),
            ("INSERT\nINTO notes VALUES ('put into alice')", "an insert into notes"),
            ("SELECT 'it''s from alice' AS note\tFROM orders", "a read from orders"),
            ("SELECT*FROM orders", "a read from orders"),
            // A driver writes its name in front, and a quote in a comment opens nothing.
            ("/* it's app */ SELECT id FROM orders", "a read from orders"),
            ("-- it's app\nWITH a AS (SELECT 1) UPDATE orders SET id = 1", "an update of orders"),
            ("/* app */ CALL shop.refresh(1)", "a call to shop.refresh"),
            ("WITH a AS (SELECT 1 /* it's */) SELECT ') update alice set' AS note FROM orders", "a read from orders"),
            ("SELECT * FROM \"from\"", "a read from from"),
            ("SELECT * FROM \"Order Details\" WHERE id = 1", "a read from Order Details"),
            ("SELECT count(*) FROM (SELECT 'join alice') s JOIN\norders o ON 1 = 1", "a read from orders"),
            ("SELECT count(*) FROM (SELECT 'from alice') s", "a read"),
            // FROM also stands between the arguments of a function and in a comparison.
            ("SELECT trim('x' FROM alice), extract(year FROM day) FROM orders", "a read from orders"),
            ("SELECT note IS DISTINCT FROM alice FROM orders", "a read from orders"),
            ("SELECT substring(code FROM 4217)", "a call to substring"),
            // What is behind a literal that never ends can be a part of it. What is in front of it can't.
            ("SELECT 'gift from alice", "a query"),
            ("SELECT 'gift', 'from alice FROM orders", "a query"),
            ("SELECT id FROM orders WHERE note = 'gift from alice", "a read from orders"),
        ] {
            assert_eq!(words(&engine, text), name, "{}: {text}", engine.as_str());
        }
    }
    for (engine, text, name) in [
        (POSTGRES, "SELECT $$ sent from alice $$ AS note FROM orders", "a read from orders"),
        (POSTGRES, "SELECT $a$ sent $$ from alice $a$ AS note FROM orders", "a read from orders"),
        (MSSQL, "SELECT N'gift from alice' AS note FROM [Order Details]", "a read from Order Details"),
        (MSSQL, "SELECT [a from b] FROM shop..orders", "a read from orders"),
        (MSSQL, "SELECT id FROM dbo.[a]]b]", "a read from a]b"),
        (MSSQL, "(@P1 int)SELECT id FROM orders WHERE id = @P1", "a read from orders"),
        (MSSQL, "/* app */ UPDATE /* it's */ STATISTICS dbo.orders", "a statistics refresh on orders"),
        (MSSQL, "SELECT 'x', 'UPDATE STATISTICS alice' AS note FROM orders", "a read from orders"),
        (MSSQL, "/* UPDATE STATISTICS alice */ DELETE FROM orders", "a delete from orders"),
        (MSSQL, "UPDATE STATISTICS /* alice */ orders WITH FULLSCAN", "a statistics refresh on orders"),
        (POSTGRES, "DELETE FROM ONLY orders WHERE id = 1", "a delete from orders"),
        (POSTGRES, "UPDATE ONLY shop.orders SET id = 1", "an update of orders"),
        (POSTGRES, "SELECT 1 FROM LATERAL (SELECT 'from alice') s", "a read"),
        (POSTGRES, "SELECT 1 FROM (SELECT 1) s JOIN LATERAL (SELECT 1) t ON true", "a read"),
        (POSTGRES, "SELECT 1 FROM \"only\"", "a read from only"),
        (MYSQL, "UPDATE LOW_PRIORITY IGNORE orders SET id = 1", "an update of orders"),
        (MYSQL, "# it's app\nSELECT id FROM orders", "a read from orders"),
        (MYSQL, "SELECT id FROM orders WHERE note = 'it\\'s from alice'", "a read from orders"),
        (MYSQL, "SELECT id FROM `shop` . `orders` # from alice", "a read from orders"),
        // Without backslash escapes, the literal is `'it\'` and never closes again after `alice`.
        (MYSQL, "SELECT 'it\\'s from alice' AS note FROM orders", "a query"),
        (MYSQL, "SELECT trim(\"x\" FROM \"alice\") FROM orders", "a read from orders"),
        (CLICKHOUSE, "SELECT x FROM (SELECT 1) ARRAY JOIN [4217] AS x", "a read"),
    ] {
        assert_eq!(words(&engine, text), name, "{}: {text}", engine.as_str());
    }
}

// What a statement does is a fact code can match, in any language; the words are said from it.
#[test]
fn a_handle_is_decided_before_it_is_worded() {
    let handle = |text| statement_handle_of(text, &culprit_mssql_portable::GRAMMAR);
    assert_eq!(handle("SELECT id FROM orders WHERE id = ?"), Handle::Read(Some("orders".into())));
    assert_eq!(handle("SELECT count(*) FROM (SELECT 1) s"), Handle::Read(None));
    assert_eq!(handle("VACUUM"), Handle::Query);
    assert_eq!(handle("CALL shop.refresh(?)"), Handle::Call("shop.refresh".into()));
    let mut q = sample();
    q.text = "WITH b AS (SELECT id FROM jobs) UPDATE jobs SET a = 1 FROM b".into();
    assert_eq!(sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR), Handle::UpdateInWith);
    assert_eq!(
        sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words(),
        Handle::UpdateInWith.words()
    );
}

/// The postgres demo with 36 hours of Culprit's scans over 40 days of totals, in which its first statement ran 30
/// times and took 9 s of the database's 30 s.
fn over_scans() -> (Snapshot, QueryStat) {
    let path = format!("{}/../../fixtures/postgres-demo.json", env!("CARGO_MANIFEST_DIR"));
    let mut s: Snapshot = serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("snapshot");
    let w = s.workload.as_mut().expect("workload");
    (w.window_start, w.window_hours) = (Some("2026-09-01T11:54:21Z".into()), Some(960.0));
    w.timeline = Some(
        serde_json::from_value(serde_json::json!({
            "source": "scans",
            "starts": ["2026-10-10T00:00:00Z", "2026-10-10T12:00:00Z", "2026-10-11T00:00:00Z"],
            "end": "2026-10-11T12:00:00Z",
            "time_ms": [10000.0, 10000.0, 10000.0],
            "executions": [5000.0, 5000.0, 5000.0]
        }))
        .expect("timeline"),
    );
    let q = &mut w.queries[0];
    q.trend = Some(culprit_model::workload::QueryTrend {
        time_ms: vec![Some(3_000.0); 3],
        executions: vec![Some(10.0); 3],
        ..Default::default()
    });
    (q.executions, q.mean_time_ms, q.total_time_ms) = (1_000.0, 60_000.0, 60_000_000.0);
    w.total_time_ms = 200_000_000.0;
    let q = s.workload.as_ref().unwrap().queries[0].clone();
    (s, q)
}

// Every phrase the shared helpers say, word for word, as English has always read it.
#[test]
fn support_phrases_read_as_english_writes_them() {
    let mut said: Vec<(String, String)> = Vec::new();
    let mut pin = |label: &str, text: String| said.push((label.to_string(), text));
    // How often, in each window.
    let s = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    let w = s.workload.as_ref().unwrap();
    pin("window", w.window_phrase());
    pin("runs 1", runs_phrase(&s, 1.0));
    pin("runs 0.4", runs_phrase(&s, 0.4));
    pin("runs 48000", runs_phrase(&s, 48_000.0));
    let q = &s.queries()[0];
    pin("statement_runs", format!("{:?}", statement_runs(&s, q)));
    pin("runs_of", runs_of(&s, q));
    pin("runs_of_all", runs_of_all(&s, &[q, &s.queries()[1]]));
    pin("cost", query_cost(w, &[q]).unwrap().amount.unwrap().render());
    pin("share", culprit_model::format::database_time_share(0.31));
    let mut short = s.clone();
    short.workload.as_mut().unwrap().window_hours = Some(5.0);
    pin("runs short", runs_phrase(&short, 3.0));
    short.workload.as_mut().unwrap().window_hours = None;
    pin("runs unknown", runs_phrase(&short, 3.0));
    let mut burst = q.clone();
    (burst.executions, burst.first_seen, burst.last_seen) =
        (750.0, Some("2026-10-11T15:51:56Z".into()), Some("2026-10-11T15:55:15Z".into()));
    pin("statement_runs burst", format!("{:?}", statement_runs(&s, &burst)));
    pin("runs_of burst", runs_of(&s, &burst));
    // Over Culprit's scans.
    let (s, q) = over_scans();
    pin("scans_sentence", scans_sentence(&s, &q, "of all database time").unwrap_or_default());
    pin("runs_of scans", runs_of(&s, &q));
    pin("cost scans", query_cost(s.workload.as_ref().unwrap(), &[&q]).unwrap().amount.unwrap().render());
    // Finding who holds a lock, on each engine.
    for engine in [
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::YUGABYTE,
    ] {
        let mut s = crate::analysis::waits::snapshot_with(engine.clone());
        let mut q = s.queries()[0].clone();
        q.executions = 50.0;
        pin(
            &format!("{engine:?} live"),
            find_lock_holder_in(&s, &q, Some(1_000.0), {
                let engine_id = s.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec()
            })
            .lead,
        );
        pin(
            &format!("{engine:?} rare"),
            find_lock_holder_in(&s, &q, Some(1.0), {
                let engine_id = s.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec()
            })
            .lead,
        );
        pin(
            &format!("{engine:?} rare runs"),
            find_lock_holder_in(&s, &q, None, {
                let engine_id = s.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec()
            })
            .lead,
        );
        let slow = log_next_waits(&s, Some(2_500.0));
        let roster = culprit_portable_roster::builtin_roster();
        let profile = crate::test_support::engine(&roster, &engine).spec();
        let sql = crate::test_support::granted_advice(profile, slow.sql.as_ref());
        pin(&format!("{engine:?} slow"), format!("{} | {:?}", slow.lead, sql));
        q.executions = 1.0;
        pin(
            &format!("{engine:?} once"),
            find_lock_holder_in(&s, &q, None, {
                let engine_id = s.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec()
            })
            .lead,
        );
        {
            let server = &mut s.server;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
            let owner = roster.require(&server.engine).unwrap();
            server.set_platform_in(Some(culprit_model::platform::Platform::AmazonRds), owner).unwrap()
        };
        pin(&format!("{engine:?} rds"), setting_change(&s.server, "max_connections", "200").how);
    }
    let mut azure = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    {
        let server = &mut azure.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::AzureSqlDatabase), owner).unwrap()
    };
    pin("azure", log_next_waits(&azure, None).lead);
    let mut sqlite = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    sqlite.server.engine = culprit_portable_roster::engine_ids::SQLITE;
    pin("sqlite", log_next_waits(&sqlite, None).lead);
    let mut pg = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    pg.settings.retain(|s| s.name != "deadlock_timeout");
    pg.settings.retain(|s| s.name != "log_lock_waits");
    let setting = |name: &str, value: &str| culprit_model::catalog::Setting {
        name: name.into(),
        value: value.into(),
        default_value: None,
        scope: "server".into(),
    };
    pg.settings.push(setting("log_lock_waits", "on"));
    pin("pg on", log_next_waits(&pg, None).lead);
    pin("pg on slow", log_next_waits(&pg, Some(800.0)).lead);
    pg.settings.push(setting("deadlock_timeout", "500"));
    pin("pg deadlock 500", log_next_waits(&pg, None).lead);
    pg.settings.retain(|s| s.name != "deadlock_timeout");
    pg.settings.push(setting("deadlock_timeout", "2s"));
    pin("pg deadlock 2s", log_next_waits(&pg, None).lead);
    // A day or more of window: a rate a day, and rare waits on MySQL.
    let mut day = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    day.workload.as_mut().unwrap().window_hours = Some(48.0);
    pin("runs a day", runs_phrase(&day, 48_000.0));
    pin("runs few", runs_phrase(&day, 1.0));
    let mut q = day.queries()[0].clone();
    q.executions = 50.0;
    pin(
        "mysql rare",
        find_lock_holder_in(&day, &q, Some(1.0), {
            let engine_id = day.server.engine.clone();
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.spec()
        })
        .lead,
    );
    pin(
        "mysql rare runs",
        find_lock_holder_in(&day, &q, None, {
            let engine_id = day.server.engine.clone();
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.spec()
        })
        .lead,
    );
    pin("mysql statement_runs", format!("{:?}", statement_runs(&day, &q)));
    pin("mysql runs_of", runs_of(&day, &q));
    let mut slow = day.clone();
    slow.settings.retain(|s| !matches!(s.name.as_str(), "slow_query_log" | "long_query_time"));
    slow.settings.push(setting("slow_query_log", "ON"));
    slow.settings.push(setting("long_query_time", "0.5"));
    pin("mysql logging", log_next_waits(&slow, Some(2_000.0)).lead);
    // A statement that stopped: nothing to catch now.
    let mut s = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let w = s.workload.as_mut().unwrap();
    (w.windowed, w.window_hours, w.window_start, w.window_end) =
        (true, Some(144.0), Some("2026-10-05T12:00:00Z".into()), Some("2026-10-11T12:00:00Z".into()));
    let mut q = s.queries()[0].clone();
    (q.executions, q.first_seen, q.last_seen) =
        (50.0, Some("2026-10-05T12:00:00Z".into()), Some("2026-10-06T12:00:00Z".into()));
    pin(
        "stopped rare",
        find_lock_holder_in(&s, &q, Some(1.0), {
            let engine_id = s.server.engine.clone();
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.spec()
        })
        .lead,
    );
    pin(
        "stopped",
        find_lock_holder_in(&s, &q, Some(10_000.0), {
            let engine_id = s.server.engine.clone();
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.spec()
        })
        .lead,
    );
    pin("stopped runs_of", runs_of(&s, &q));
    pin("stopped statement_runs", format!("{:?}", statement_runs(&s, &q)));
    let mut maria = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    maria.server.product = "MariaDB 11.8.9".into();
    pin("mariadb", log_next_waits(&maria, Some(500.0)).lead);
    // Since when counters count.
    let mut yb = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::YUGABYTE);
    yb.pressure = None;
    pin("since yugabyte", {
        let snapshot: &crate::SnapshotDraft = &yb;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::support::since_phrase_in(snapshot, culprit_model::engine_access::EngineAccess::admitted(owner))
    });
    let mut userstat = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    userstat.server.product = "MariaDB 11.8.9".into();
    userstat.server.capabilities.retain(|c| *c != Capability::PerformanceSchema);
    userstat.server.capabilities.push(Capability::IndexUsage);
    pin("since userstat", {
        let snapshot: &crate::SnapshotDraft = &userstat;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::support::since_phrase_in(snapshot, culprit_model::engine_access::EngineAccess::admitted(owner))
    });
    let mut reset = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    let w = reset.workload.as_mut().unwrap();
    w.kind = Some(culprit_model::WorkloadKind::PerformanceSchema);
    reset.server.started_at = Some("2026-01-01T00:00:00Z".into());
    pin(
        "since reset",
        format!("{} | {}", counters_may_be_reset(&reset), {
            let snapshot: &crate::SnapshotDraft = &reset;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::since_phrase_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }),
    );
    // Statements named by what they do.
    for text in [
        "INSERT INTO orders (id) VALUES (1)",
        "MERGE INTO stock USING x ON 1 = 1 WHEN MATCHED THEN DELETE",
        "DELETE FROM jobs WHERE id = 1",
        "VACUUM",
        "WITH x AS (SELECT 1) UPDATE t SET a = 1 FROM x",
    ] {
        pin(text, sql_server_rules().statement_handle_of(text, &culprit_mssql_portable::GRAMMAR).words());
    }
    let mut q = sample();
    q.object_name = Some("dbo.usp_refresh".into());
    pin("object", sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words());
    let mut q = sample();
    q.text = "WITH b AS (SELECT id FROM jobs) DELETE FROM jobs USING b".into();
    q.resolved_write_target = Some("public.jobs".into());
    pin("resolved delete", sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words());
    q.resolved_write_target = None;
    q.text = "WITH b AS (SELECT id FROM jobs) UPDATE jobs SET a = 1 FROM b".into();
    pin("with update", sql_server_rules().query_handle_of(&q, &culprit_mssql_portable::GRAMMAR).words());
    let live = "Find what holds the locks while it waits (Live shows the blocking chain).";
    let reported = "Have the next ones reported instead: SQL Server's blocked process report names the session holding \
                    the lock, with its statement, for each wait longer than the server's blocked process threshold (s) \
                    (0, off, by default; sp_configure sets it). Capture sqlserver.blocked_process_report in an event \
                    session to keep them.";
    let rds = "Set max_connections to 200 in the instance's DB parameter group.";
    let yugabyte = "Correlate YSQL statement logs and DocDB wait-queue evidence by transaction, node and time. Configure \
                    supported logging through YugabyteDB administration.";
    let expected: Vec<(&str, String)> = vec![
        ("window", "the last 5 hours".into()),
        ("runs 1", "once in 5 hours".into()),
        ("runs 0.4", "0 times in 5 hours".into()),
        ("runs 48000", "48K times in 5 hours".into()),
        ("statement_runs", r#"("1.2K times in 5 hours", "")"#.into()),
        ("runs_of", "1.2K times in 5 hours".into()),
        ("runs_of_all", "1.8K times in 5 hours".into()),
        ("cost", "22.2 s of database time over the last 5 hours (54%)".into()),
        ("share", "31% of database time".into()),
        ("runs short", "3 times in 5 hours".into()),
        ("runs unknown", "3 times over the recorded workload window".into()),
        ("statement_runs burst", r#"("750 times in 5 hours", "")"#.into()),
        ("runs_of burst", "750 times in 5 hours".into()),
        (
            "scans_sentence",
            "It ran about 20 times a day at 300 ms on average over 36 hours of Culprit's own scans: 30% of all \
             database time in them (1 min on average over the 40 days since statistics were reset)."
                .into(),
        ),
        ("runs_of scans", "about 20 times a day over 36 hours of Culprit's scans".into()),
        ("cost scans", "9.0 s of database time over 36 hours of Culprit's scans (30%)".into()),
        (r#"EngineId("mssql") live"#, live.into()),
        (
            r#"EngineId("mssql") rare"#,
            format!(
                "Its waits can come from as few as 1 run in the last 5 hours, too few to count on catching one while \
                 it happens. {reported}"
            ),
        ),
        (r#"EngineId("mssql") rare runs"#, live.into()),
        (r#"EngineId("mssql") slow"#, format!("{reported} | None")),
        (
            r#"EngineId("mssql") once"#,
            "It ran once in the last 5 hours, so there is no wait to catch now; if it runs again, have its lock waits \
             logged (SQL Server's blocked process report names the holder) to see what holds them."
                .into(),
        ),
        (r#"EngineId("mssql") rds"#, rds.into()),
        (r#"EngineId("postgres") live"#, live.into()),
        (
            r#"EngineId("postgres") rare"#,
            "Its waits can come from as few as 1 run in the 5 hours since statistics were reset, too few to count on \
             catching one while it happens. Have the next ones logged instead. Set log_lock_waits to on and reload \
             the configuration (settings marked as needing a restart take effect after one). log_lock_waits then \
             logs each lock wait longer than deadlock_timeout (1 s by default) with the process holding the lock."
                .into(),
        ),
        (r#"EngineId("postgres") rare runs"#, live.into()),
        (
            r#"EngineId("postgres") slow"#,
            "Have the next ones logged instead. Set log_lock_waits to on and log_min_duration_statement to 2.5s and \
             reload the configuration (settings marked as needing a restart take effect after one). log_lock_waits \
             then logs each lock wait longer than deadlock_timeout (1 s by default) with the process holding the \
             lock, and log_min_duration_statement each statement slower than 2.5s (any statement, not only this one) \
             with its duration. | Some(\"ALTER SYSTEM SET log_lock_waits = 'on';\\nSELECT pg_reload_conf();\\nALTER \
             SYSTEM SET log_min_duration_statement = '2.5s';\\nSELECT pg_reload_conf();\")"
                .into(),
        ),
        (
            r#"EngineId("postgres") once"#,
            "It ran once in the 5 hours since statistics were reset, so there is no wait to catch now; if it runs \
             again, have its lock waits logged (log_lock_waits) to see what holds them."
                .into(),
        ),
        (r#"EngineId("postgres") rds"#, rds.into()),
        (r#"EngineId("mysql") live"#, live.into()),
        (r#"EngineId("mysql") rare"#, live.into()),
        (r#"EngineId("mysql") rare runs"#, live.into()),
        (
            r#"EngineId("mysql") slow"#,
            "Have the next ones logged instead. Set slow_query_log to ON and long_query_time to 2.5; SET PERSIST \
             keeps it across restarts. The slow query log then keeps each statement slower than 2.5 s with its lock \
             time and when it ran; MySQL keeps no record of who held the lock, so match those times with what the \
             application ran then. | Some(\"SET PERSIST slow_query_log = 'ON';\\nSET PERSIST long_query_time = \
             2.5;\")"
                .into(),
        ),
        (
            r#"EngineId("mysql") once"#,
            "It ran once in the 2 minutes since statistics were reset, so there is no wait to catch now; if it runs \
             again, have its lock waits logged (the slow query log, with its lock time) to see what holds them."
                .into(),
        ),
        (r#"EngineId("mysql") rds"#, rds.into()),
        (r#"EngineId("yugabyte") live"#, live.into()),
        (r#"EngineId("yugabyte") rare"#, live.into()),
        (r#"EngineId("yugabyte") rare runs"#, live.into()),
        (r#"EngineId("yugabyte") slow"#, format!("{yugabyte} | None")),
        (
            r#"EngineId("yugabyte") once"#,
            "It ran once in the 1 minute since statistics were reset, so there is no wait to catch now; if it runs \
             again, have its lock waits logged (YSQL statement logs and DocDB wait-queue evidence) to see what holds \
             them."
                .into(),
        ),
        (r#"EngineId("yugabyte") rds"#, rds.into()),
        (
            "azure",
            "Query Store keeps when it waited, interval by interval (sys.query_store_wait_stats), not who held the \
             lock: match the intervals of its waits with what the application ran then."
                .into(),
        ),
        (
            "sqlite",
            "SQLite keeps no record of what held the file's write lock: the application's own logs of its writes at \
             those times say which one it was."
                .into(),
        ),
        (
            "pg on",
            "Log_lock_waits is on already, and logs each lock wait longer than deadlock_timeout (1 s by default) with \
             the process holding the lock: the server log has the next ones, with the process holding the lock."
                .into(),
        ),
        (
            "pg on slow",
            "Have the next ones logged instead. Set log_min_duration_statement to 800ms and reload the configuration \
             (settings marked as needing a restart take effect after one). log_lock_waits is on already, and logs \
             each lock wait longer than deadlock_timeout (1 s by default) with the process holding the lock, and \
             log_min_duration_statement each statement slower than 800ms (any statement, not only this one) with its \
             duration."
                .into(),
        ),
        (
            "pg deadlock 500",
            "Log_lock_waits is on already, and logs each lock wait longer than deadlock_timeout (500 ms) with the \
             process holding the lock: the server log has the next ones, with the process holding the lock."
                .into(),
        ),
        (
            "pg deadlock 2s",
            "Log_lock_waits is on already, and logs each lock wait longer than deadlock_timeout (2s) with the process \
             holding the lock: the server log has the next ones, with the process holding the lock."
                .into(),
        ),
        ("runs a day", "about 24K times a day".into()),
        ("runs few", "once in the 2 days since statistics were reset".into()),
        (
            "mysql rare",
            "Its waits can come from as few as 1 run in the 2 days since statistics were reset, too few to count on \
             catching one while it happens. Have the next ones logged instead. Set slow_query_log to ON and \
             long_query_time to 1; SET PERSIST keeps it across restarts. The slow query log then keeps each statement \
             slower than 1 s with its lock time and when it ran; MySQL keeps no record of who held the lock, so match \
             those times with what the application ran then."
                .into(),
        ),
        ("mysql rare runs", live.into()),
        ("mysql statement_runs", r#"("50 times", ", on Oct 11 at 12:07 UTC")"#.into()),
        ("mysql runs_of", "50 times on Oct 11 at 12:07 UTC".into()),
        (
            "mysql logging",
            "Look for the next ones in the slow query log. The slow query log already keeps each statement slower \
             than 0.5 s with its lock time and when it ran; MySQL keeps no record of who held the lock, so match \
             those times with what the application ran then."
                .into(),
        ),
        (
            "stopped rare",
            "It no longer runs, so there is no wait to catch now; if it comes back, have its lock waits logged \
             (log_lock_waits): its runs are too few to catch one while it waits."
                .into(),
        ),
        (
            "stopped",
            "It no longer runs, so there is no wait to catch now; if it comes back, find what holds the locks while \
             it waits (Live shows the blocking chain)."
                .into(),
        ),
        ("stopped runs_of", "about 8 times a day".into()),
        ("stopped statement_runs", r#"("about 8 times a day", "")"#.into()),
        (
            "mariadb",
            "Have the next ones logged instead. Set slow_query_log to ON and long_query_time to 0.5 now, and in the \
             server's option file (my.cnf) so it survives a restart. The slow query log then keeps each statement \
             slower than 0.5 s with its lock time and when it ran; MariaDB keeps no record of who held the lock, so \
             match those times with what the application ran then. Written to a table (TABLE in log_output), MariaDB \
             counts the whole run of each statement it logs as that statement's lock time, so their lock time says \
             nothing (Culprit reads it as unknown); written to a file (FILE), it is the real wait."
                .into(),
        ),
        (
            "since yugabyte",
            "across cluster nodes since each node's database counters were reset; no common counting period is known"
                .into(),
        ),
        ("since userstat", "since userstat was turned on or its statistics last flushed".into()),
        ("since reset", "true | since the server started or its performance_schema counters were last reset".into()),
        ("INSERT INTO orders (id) VALUES (1)", "an insert into orders".into()),
        ("MERGE INTO stock USING x ON 1 = 1 WHEN MATCHED THEN DELETE", "a merge into stock".into()),
        ("DELETE FROM jobs WHERE id = 1", "a delete from jobs".into()),
        ("VACUUM", "a query".into()),
        ("WITH x AS (SELECT 1) UPDATE t SET a = 1 FROM x", "an update of t".into()),
        ("object", "a statement in dbo.usp_refresh".into()),
        ("resolved delete", "a delete from jobs".into()),
        ("with update", "an update in a WITH statement".into()),
    ];
    let differ: Vec<String> = said
        .iter()
        .zip(&expected)
        .filter(|((label, text), (want_label, want))| label != want_label || text != want)
        .map(|((label, text), (_, want))| format!("{label}:\n  said: {text}\n  want: {want}"))
        .collect();
    assert!(differ.is_empty() && said.len() == expected.len(), "{}", differ.join("\n"));
}
#[test]
fn unqualified_catalog_reads_require_the_engine_and_relation_to_agree() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    snapshot.workload.as_mut().unwrap().queries.truncate(1);
    for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
        snapshot.server.engine = engine.clone();
        for (text, catalog) in [
            ("SELECT * FROM PG_CLASS", true),
            ("SELECT * FROM pg_namespace", true),
            ("SELECT * FROM \"PG_CLASS\"", false),
            ("SELECT 'pg_class' FROM orders", false),
            ("SELECT pg_class FROM orders", false),
            ("SELECT * FROM pg_unknown", false),
        ] {
            snapshot.workload.as_mut().unwrap().queries[0].text = text.into();
            let excluded = {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::support::app_queries_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .next()
            .is_none();
            assert_eq!(excluded, catalog && matches!(engine.as_str(), "postgres" | "yugabyte"), "{engine:?} · {text}");
        }
    }
}

pub(crate) fn monitored_plan(query: &QueryStat) -> bool {
    let Some(plan) = &query.plan else { return false };
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
    crate::analysis::support::check_query_plan(query, Some(plans))
        .is_some_and(|input| input.policy().is_monitoring_text(&query.text))
}

#[test]
fn detached_plan_can_classify_an_unqualified_monitoring_relation() {
    let snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let mut q = snapshot.queries().iter().find(|q| q.plan.is_some()).unwrap().clone();
    let plan = q.plan.take().unwrap();
    q.text = "SELECT * FROM pg_class".into();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
    let view = plans.plan_view(&plan).unwrap().unwrap();
    assert!(!crate::analysis::support::tests::monitored_plan(&q));
    assert!(view.policy().is_monitoring_text(&q.text));
}
