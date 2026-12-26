use super::{Finding, t};
use crate::SnapshotDraft as Snapshot;
use crate::analysis::postgres_settings_fixture::record_settings_acquisition;
use crate::analysis::waits::snapshot_with;
use crate::test_support::granted_fix;
use crate::{Pressure, WaitStat};
use culprit_model::Severity;
use culprit_model::SignalScope;
use culprit_model::{
    catalog::Setting,
    resources::{Signal, SignalUnit},
};

fn versioning_candidate(query: &crate::QueryStat) -> bool {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    culprit_check_kit::query_health::row_versioning_candidate(
        &query.text,
        query.plan.as_ref().map(|plan| plan.portable()),
        owner.spec(),
    )
}

#[test]
fn versioning_eligibility_distinguishes_native_lock_hints_from_quoted_values_and_refuses_unknown_hints() {
    let mut read = fixture("mssql-demo.json").workload.unwrap().queries[0].clone();
    read.plan = None;
    for (text, expected) in [
        ("SELECT id FROM dbo.jobs WHERE state = 'UPDLOCK'", true),
        ("SELECT id FROM dbo.jobs WITH (UPDLOCK, ROWLOCK)", false),
        ("SELECT id FROM dbo.jobs WITH (NOT_A_HINT)", false),
        ("SELECT id FROM dbo.jobs WITH (UPDLOCK, XLOCK)", false),
        ("SELECT id FROM dbo.jobs WITH (HOLDLOCK)", false),
    ] {
        read.text = text.into();
        assert_eq!(versioning_candidate(&read), expected, "{text}");
    }
    read.text = "SELECT id FROM dbo.jobs".into();
    assert!(versioning_candidate(&read));
    read.plan = fixture("postgres-demo.json").workload.unwrap().queries.into_iter().find_map(|q| q.plan);
    assert!(read.plan.is_some());
    assert!(!versioning_candidate(&read));
}

fn set(s: &mut Snapshot, name: &str, value: &str) {
    s.settings.retain(|x| !x.name.eq_ignore_ascii_case(name));
    s.settings.push(Setting { name: name.into(), value: value.into(), default_value: None, scope: "server".into() });
}

fn found<'a>(findings: &'a [Finding], id: &str) -> Option<&'a Finding> {
    findings.iter().find(|f| f.id.as_str() == id)
}

fn check_config(snapshot: &Snapshot) -> Vec<crate::Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let source = crate::ResolvedSnapshot::open(snapshot, &roster, owner).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let contributions = inputs.contributions(culprit_check_kit::Contributions::default()).unwrap();
    super::run(&super::CheckContext::new(source, &inputs.scan(&contributions).unwrap()).unwrap()).unwrap()
}

fn buffer_pool_finding(snapshot: &Snapshot) -> Option<Finding> {
    check_config(snapshot).into_iter().find(|finding| finding.id == "config:innodb_buffer_pool_size")
}

fn fixture(name: &str) -> Snapshot {
    let text =
        std::fs::read_to_string(format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).expect("fixture");
    serde_json::from_str(&text).expect("snapshot")
}

#[test]
fn database_switch_advice_requires_an_uncontested_explicit_value_at_database_scope() {
    for (name, value, id) in [
        ("is_read_committed_snapshot_on", "0", "config:read-committed-snapshot"),
        ("LEGACY_CARDINALITY_ESTIMATION", "1", "config:legacy-cardinality-estimation"),
    ] {
        let mut snapshot = fixture("mssql-demo.json");
        let index = snapshot.settings.iter().position(|row| row.name == name).unwrap();
        snapshot.settings[index].value = value.into();
        let option = snapshot.settings.remove(index);
        let qualifies = |rows: &[Setting]| {
            let mut observed = snapshot.clone();
            observed.settings.extend_from_slice(rows);
            found(&check_config(&observed), id).is_some()
        };
        assert!(qualifies(std::slice::from_ref(&option)), "{name}");
        assert!(!qualifies(&[]), "{name}");
        for invalid in [
            Setting { scope: "server".into(), ..option.clone() },
            Setting { value: "unknown".into(), ..option.clone() },
        ] {
            assert!(!qualifies(&[invalid]), "{name}");
        }
        let opposite = Setting {
            name: name.to_ascii_lowercase(),
            value: if value == "0" { "1".into() } else { "0".into() },
            ..option.clone()
        };
        assert!(!qualifies(&[option.clone(), opposite.clone()]), "{name}");
        assert!(!qualifies(&[opposite, option.clone()]), "{name}");
        assert!(!qualifies(&[option.clone(), option]), "{name}");
    }
}

#[test]
fn rcsi_preserves_lock_symptoms_without_claiming_a_proven_isolation_cure() {
    let mut s = fixture("mssql-demo.json");
    let advice = found(&check_config(&s), "config:read-committed-snapshot").cloned().unwrap();
    assert_eq!(advice.severity, Severity::Low);
    assert!(advice.title.contains("review row versioning"), "{}", advice.title);
    let sql = granted_fix(&s, advice.fix.as_ref().unwrap()).unwrap();
    assert!(sql.contains("WITH NO_WAIT"));
    assert!(!sql.contains("ROLLBACK"));

    let w = s.workload.as_mut().unwrap();
    let read = w.queries.iter_mut().find(|q| q.text.starts_with("SELECT")).unwrap();
    read.waits.push(WaitStat {
        mechanism: None,
        category: culprit_model::waits::WaitClass::Lock.category().into(),
        wait_type: None,
        wait_ms: Some(300_000.0),
        tasks: None,
    });
    w.total_time_ms += 300_000.0;
    let candidate = found(&check_config(&s), "config:read-committed-snapshot").cloned().unwrap();
    assert_eq!(candidate.severity, Severity::Medium);
    assert!(candidate.summary.contains("at least 5 min of lock waits"), "{}", candidate.summary);
    assert!(candidate.summary.contains("do not identify the lock mode or blocker"));
    assert!(candidate.fix.as_ref().unwrap().sql.is_none());
    assert!(candidate.fix.as_ref().unwrap().summary.contains("locking hints"));
    assert!(candidate.verify[0].contains("schema lock"));
    assert_eq!(candidate.metrics[0].value, 300_000.0);

    set(&mut s, "snapshot_isolation_state_desc", "ON");
    assert!(found(&check_config(&s), "config:read-committed-snapshot").unwrap().fix.as_ref().unwrap().sql.is_none());
    let mut general = fixture("mssql-demo.json");
    set(&mut general, "snapshot_isolation_state_desc", "ON");
    let advice = found(&check_config(&general), "config:read-committed-snapshot").cloned().unwrap();
    assert!(advice.fix.as_ref().unwrap().cost.as_deref().unwrap().contains("ALLOW_SNAPSHOT_ISOLATION is already on"));
}

#[test]
fn rcsi_candidate_keeps_share_cadence_and_largest_reader_as_observations() {
    let mut s = fixture("mssql-demo.json");
    let w = s.workload.as_mut().unwrap();
    w.window_hours = Some(146.66);
    let read = w.queries.iter_mut().find(|q| q.text.starts_with("SELECT")).unwrap();
    read.waits.push(WaitStat {
        mechanism: None,
        category: culprit_model::waits::WaitClass::Lock.category().into(),
        wait_type: None,
        wait_ms: Some(71_692.0),
        tasks: None,
    });
    (read.first_seen, read.last_seen, read.trend) = (None, None, None);
    w.total_time_ms = 335_668.0;
    let f = found(&check_config(&s), "config:read-committed-snapshot").cloned().unwrap();
    assert_eq!(f.severity, Severity::Low, "about 12 s a day");
    assert!(f.summary.contains("at least 1 min of lock waits"), "{}", f.summary);
    assert!(f.summary.contains("nearly all for a read from"), "{}", f.summary);
    assert!(f.summary.contains("21% of captured workload time"), "{}", f.summary);
    assert!(f.summary.contains("at least 11.7 s a day"), "{}", f.summary);
    assert!(!f.summary.contains("locks held by writes"), "{}", f.summary);
    assert!(!f.summary.contains("costs little"), "{}", f.summary);
    assert!(f.fix.as_ref().unwrap().sql.is_none());

    let mut s = fixture("mssql-demo.json");
    for q in &mut s.workload.as_mut().unwrap().queries {
        q.waits.clear();
        q.waits_coverage = None;
    }
    let f = found(&check_config(&s), "config:read-committed-snapshot").cloned().unwrap();
    assert!(f.summary.contains("does not establish how long reads waited for locks"), "{}", f.summary);
    assert_eq!(f.verify, vec!["Re-scan once the change has taken effect: this finding is gone.".to_string()]);
}

#[test]
fn schema_and_unknown_aggregate_lock_waits_require_resource_investigation_before_setting_sql() {
    for native_type in [Some("LCK_M_SCH_S"), Some("LCK_M_S"), None] {
        let mut s = fixture("mssql-demo.json");
        let w = s.workload.as_mut().unwrap();
        let read = w.queries.iter_mut().find(|query| versioning_candidate(query)).unwrap();
        read.waits = vec![WaitStat {
            mechanism: None,
            category: culprit_model::waits::WaitClass::Lock.category().into(),
            wait_type: native_type.map(str::to_owned),
            wait_ms: Some(300_000.0),
            tasks: None,
        }];
        read.waits_coverage = Some(culprit_model::waits::QueryWaitCoverage {
            classes: vec![culprit_model::waits::WaitClass::Lock],
            complete: true,
        });
        w.total_time_ms += 300_000.0;
        let candidate = found(&check_config(&s), "config:read-committed-snapshot").cloned().unwrap();
        assert_eq!(candidate.severity, Severity::Medium);
        assert!(candidate.title.contains("investigate the blocking resource"));
        assert!(candidate.summary.contains("do not establish that row versioning would remove"));
        assert!(!candidate.summary.contains("held by writes"));
        assert!(candidate.fix.as_ref().unwrap().sql.is_none());
        assert!(candidate.verify[0].contains("ordinary READ COMMITTED"));
        assert_eq!(candidate.metrics[0].value, 300_000.0);
    }
}

#[test]
fn a_heuristic_deadlock_advice_link_does_not_establish_a_read_write_blocking_cause() {
    let mut s = fixture("mssql-demo.json");
    let before = found(&check_config(&s), "config:read-committed-snapshot").cloned().unwrap();
    let mut deadlock = culprit_model::deadlock::Deadlock::new("fixture", None, vec![], vec![]);
    deadlock.pattern = culprit_model::deadlock::DeadlockPattern::KeyLookup;
    deadlock.fixes.push(culprit_model::deadlock::DeadlockFix {
        finding: Some("config:read-committed-snapshot".into()),
        kind: Some(culprit_model::deadlock::DeadlockFixKind::ReadCommittedSnapshot),
        ..Default::default()
    });
    s.deadlocks = Some(culprit_model::deadlock::DeadlockReport { deadlocks: vec![deadlock], ..Default::default() });
    let after = found(&check_config(&s), "config:read-committed-snapshot").cloned().unwrap();
    assert_eq!(after.severity, before.severity);
    assert_eq!(after.title, before.title);
    assert_eq!(after.summary, before.summary);
}

#[test]
fn registered_configuration_checks_accept_only_their_own_admitted_source() {
    use culprit_check_kit::evidence::requirements::Requirement;
    use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES, SQLITE};

    let roster = culprit_portable_roster::builtin_roster();
    let registration =
        crate::analysis::checks::KitCheck::info_in(&super::ConfigCheck, culprit_model::CheckEngines::Admitted(&roster));
    let owners = [MSSQL, MYSQL, POSTGRES, SQLITE];
    for engine in roster.engines() {
        let snapshot = snapshot_with(engine.id());
        let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let supported = owners.contains(&engine.id());
        assert_eq!(registration.engines.contains(&engine.id()), supported);
        let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
        let supplied = culprit_check_kit::Contributions::default();
        let scan = inputs.scan(&supplied).unwrap();
        let context = super::CheckContext::new(source, &scan).unwrap();
        let check = super::bound(&context).unwrap();
        assert_eq!(check.is_some(), supported);
        if let Some(check) = check {
            let declaration = check.declaration();
            assert_eq!(declaration.id, registration.id);
            assert_eq!(declaration.category, registration.category);
            assert!(matches!(declaration.requires, [Requirement::Settings, Requirement::ConfigurationApplicability]));
            assert!(std::ptr::eq(declaration.requires, culprit_check_kit::settings::CONFIGURATION.requires));
            for owner in roster.engines() {
                assert_eq!(declaration.applies(owner, &[]), engine.id() == owner.id());
            }
        }
        for other in [MYSQL].iter().filter(|id| **id != engine.id()) {
            let evaluator = crate::native_spec(roster.require(other).unwrap());
            assert!(
                evaluator.checks().configuration(source).is_err(),
                "{other:?} accepted settings for {:?}",
                engine.id()
            );
        }
    }
}

#[test]
fn rcsi_uses_the_admitted_read_not_a_same_scan_copy_with_different_lock_hints() {
    use culprit_model::waits::{QueryWaitCoverage, WaitClass};

    let mut initial = fixture("mssql-demo.json");
    let workload = initial.workload.as_mut().unwrap();
    let mut read = workload.queries.iter().find(|q| versioning_candidate(q)).unwrap().clone();
    read.plan = None;
    read.text = "SELECT id FROM dbo.jobs".into();
    read.waits = vec![WaitStat {
        mechanism: None,
        category: WaitClass::Lock.category().into(),
        wait_type: None,
        wait_ms: Some(300_000.0),
        tasks: None,
    }];
    read.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: true });
    workload.queries = vec![read];
    let mut locked = initial.clone();
    locked.workload.as_mut().unwrap().queries[0].text = "SELECT id FROM dbo.jobs WITH (UPDLOCK)".into();

    let roster = culprit_portable_roster::builtin_roster();
    use culprit_check_kit::Check as _;
    let diagnosis = culprit_mssql::config_check::MssqlConfigDiagnosis;
    let summary = |snapshot: &Snapshot| {
        let admitted = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(admitted).unwrap();
        let contributions = inputs.contributions(culprit_check_kit::Contributions::default()).unwrap();
        let scan = inputs.scan(&contributions).unwrap();
        let findings = diagnosis.run(&scan).unwrap().listed;
        findings.iter().find(|finding| finding.id == "config:read-committed-snapshot").unwrap().summary.clone()
    };
    assert!(summary(&initial).contains("nearly all for a read from"));
    assert!(summary(&locked).contains("does not establish how long reads waited for locks"));
}

#[test]
fn rcsi_absence_requires_qualified_lock_measurements_for_every_captured_read() {
    use culprit_model::waits::{QueryWaitCoverage, WaitClass};
    let mut s = fixture("mssql-demo.json");
    let workload = s.workload.as_mut().unwrap();
    let mut read = workload.queries.iter().find(|q| versioning_candidate(q)).unwrap().clone();
    read.waits =
        vec![WaitStat { mechanism: None, category: "IO".into(), wait_type: None, wait_ms: Some(100.0), tasks: None }];
    read.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: true });
    let mut unqualified = read.clone();
    unqualified.id.push_str("-unqualified");
    unqualified.waits_coverage = None;
    workload.queries = vec![read, unqualified];

    let summary = |s: &Snapshot| found(&check_config(s), "config:read-committed-snapshot").unwrap().summary.clone();
    assert!(summary(&s).contains("does not establish how long reads waited for locks"));

    let queries = &mut s.workload.as_mut().unwrap().queries;
    queries[1].waits_coverage = queries[0].waits_coverage.clone();
    assert!(summary(&s).contains("No lock waits were recorded for the captured reads considered here"));

    s.workload.as_mut().unwrap().queries.clear();
    assert!(summary(&s).contains("does not establish how long reads waited for locks"));
}

// C6: the threshold is moot where nothing goes parallel; RDS words it as its parameter group.
#[test]
fn cost_threshold_only_where_plans_can_go_parallel() {
    let mut s = fixture("mssql-demo.json");
    let f = found(&check_config(&s), "config:cost-threshold-for-parallelism").cloned().unwrap();
    assert!(granted_fix(&s, f.fix.as_ref().unwrap()).unwrap().contains("show advanced options"));
    set(&mut s, "MAXDOP", "1");
    assert!(found(&check_config(&s), "config:cost-threshold-for-parallelism").is_none());
    set(&mut s, "MAXDOP", "0");
    set(&mut s, "max degree of parallelism", "1");
    assert!(found(&check_config(&s), "config:cost-threshold-for-parallelism").is_none());
    set(&mut s, "max degree of parallelism", "0");
    {
        let server = &mut s.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::AmazonRds), owner).unwrap()
    };
    let fix = found(&check_config(&s), "config:cost-threshold-for-parallelism").cloned().unwrap().base.fix.unwrap();
    assert!(fix.sql.is_none() && fix.summary.contains("DB parameter group"), "{}", fix.summary);
}

// C20: Azure SQL reports version 12.0 whatever it runs; the level it offers comes from the service.
#[test]
fn azure_compatibility_level_is_not_read_from_the_version() {
    let mut s = fixture("mssql-demo.json");
    {
        let server = &mut s.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::AzureSqlDatabase), owner).unwrap()
    };
    s.server.version = "12.0.2000.8".into();
    set(&mut s, "compatibility_level", "150");
    assert!(found(&check_config(&s), "config:compatibility-level").is_none(), "150 is one step behind 160");
    set(&mut s, "compatibility_level", "130");
    let f = found(&check_config(&s), "config:compatibility-level").cloned().unwrap();
    assert!(granted_fix(&s, f.fix.as_ref().unwrap()).unwrap().contains("COMPATIBILITY_LEVEL = 160"));
    assert!(f.summary.starts_with("Azure SQL Database supports level 160"), "{}", f.summary);
}

// C20: some products need automatic statistics creation off.
#[test]
fn auto_create_statistics_off_is_medium_with_the_vendor_caveat() {
    let mut s = fixture("mssql-demo.json");
    s.settings.iter_mut().find(|row| row.name == "is_auto_create_stats_on").unwrap().value = "0".into();
    let f = found(&check_config(&s), "config:auto_create_statistics").cloned().unwrap();
    assert_eq!(f.severity, Severity::Medium);
    assert!(f.caveats[0].contains("SharePoint"));
    let setting = s.settings.iter_mut().find(|row| row.name == "is_auto_create_stats_on").unwrap();
    setting.scope = "server".into();
    assert!(found(&check_config(&s), "config:auto_create_statistics").is_none());
}

// C9: read-only by design (a secondary replica) isn't a size problem; the size limit gets more room, never less.
#[test]
fn query_store_read_only_says_why() {
    let mut s = fixture("mssql-demo.json");
    set(&mut s, "query_store_options.actual_state_desc", "READ_ONLY");
    set(&mut s, "query_store_options.readonly_reason", "8");
    assert!(found(&check_config(&s), "config:query-store").is_none());
    set(&mut s, "query_store_options.readonly_reason", "65536");
    set(&mut s, "query_store_options.max_storage_size_mb", "4096");
    let f = found(&check_config(&s), "config:query-store").cloned().unwrap();
    assert!(f.summary.contains("reached its size limit"), "{}", f.summary);
    assert!(granted_fix(&s, f.fix.as_ref().unwrap()).unwrap().contains("MAX_STORAGE_SIZE_MB = 8192"));
    set(&mut s, "query_store_options.readonly_reason", "131072");
    let f = found(&check_config(&s), "config:query-store").cloned().unwrap();
    assert!(granted_fix(&s, f.fix.as_ref().unwrap()).unwrap().contains("QUERY_CAPTURE_MODE = AUTO"));
    // Its own setting. That can be on purpose, but nothing is recorded all the same.
    set(&mut s, "query_store_options.readonly_reason", "0");
    let f = found(&check_config(&s), "config:query-store").cloned().unwrap();
    assert_eq!(f.severity, Severity::Low);
    assert!(f.summary.contains("on purpose") && !f.summary.contains("reason code"), "{}", f.summary);
}

#[test]
fn secondary_capture_is_readable_without_borrowing_primary_store_capacity() {
    let mut snapshot = fixture("mssql-demo.json");
    set(&mut snapshot, "query_store_options.actual_state_desc", "READ_CAPTURE_SECONDARY");
    set(&mut snapshot, "query_store_options.readonly_reason", "8");
    set(&mut snapshot, "query_store_options.size_based_cleanup_mode_desc", "OFF");
    set(&mut snapshot, "query_store_options.current_storage_size_mb", "1000");
    set(&mut snapshot, "query_store_options.max_storage_size_mb", "1000");
    set(&mut snapshot, "query_store_options.query_capture_mode_desc", "ALL");
    let findings = check_config(&snapshot);
    assert!(found(&findings, "config:query-store").is_none());
    assert!(found(&findings, "config:query-store-size").is_none());
    assert!(found(&findings, "config:query-store-capture").is_some());
    let capture = found(&findings, "config:query-store-capture").unwrap();
    assert!(capture.fix.as_ref().unwrap().sql.is_none());
    assert!(capture.caveats.contains(&t!("common.query_store.primary_configuration")));
    set(&mut snapshot, "query_store_options.wait_stats_capture_mode_desc", "OFF");
    let findings = check_config(&snapshot);
    assert!(found(&findings, "config:query-store-waits").unwrap().fix.as_ref().unwrap().sql.is_none());
}

// C7: managed services refuse ALTER SYSTEM and SET GLOBAL; the advice names their control instead.
#[test]
fn postgres_timing_advice_requires_one_explicitly_disabled_server_setting() {
    let mut pg = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let warns = |snapshot: &Snapshot| found(&check_config(snapshot), "config:track_io_timing").is_some();
    for unknown in ["", "future_mode", "enabled"] {
        set(&mut pg, "track_io_timing", unknown);
        assert!(!warns(&pg), "{unknown:?}");
    }
    set(&mut pg, "track_io_timing", "off");
    assert!(warns(&pg));
    let setting = pg.settings.last_mut().unwrap();
    setting.scope = "session".into();
    assert!(!warns(&pg));
    set(&mut pg, "track_io_timing", "no");
    pg.settings.push(Setting {
        name: "TRACK_IO_TIMING".into(),
        value: "on".into(),
        scope: "server".into(),
        default_value: None,
    });
    assert!(!warns(&pg));
    pg.settings.reverse();
    assert!(!warns(&pg));
}

#[test]
fn settings_on_managed_services_name_the_platform_control() {
    let mut pg = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    set(&mut pg, "track_io_timing", "off");
    let fix = found(&check_config(&pg), "config:track_io_timing").cloned().unwrap().base.fix.unwrap();
    assert!(granted_fix(&pg, &fix).unwrap().starts_with("ALTER SYSTEM SET track_io_timing"));
    {
        let server = &mut pg.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::AmazonRds), owner).unwrap()
    };
    let fix = found(&check_config(&pg), "config:track_io_timing").cloned().unwrap().base.fix.unwrap();
    assert!(fix.sql.is_none() && fix.summary.contains("DB parameter group"), "{}", fix.summary);

    let mut my = snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    set(&mut my, "slow_query_log", "OFF");
    set(&mut my, "log_output", "FILE");
    let fix = found(&check_config(&my), "config:slow_query_log").cloned().unwrap().base.fix.unwrap();
    assert!(granted_fix(&my, &fix).unwrap().contains("slow_query_log = 'ON'"), "{:?}", fix.sql);
    {
        let server = &mut my.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::GoogleCloudSql), owner).unwrap()
    };
    let fix = found(&check_config(&my), "config:slow_query_log").cloned().unwrap().base.fix.unwrap();
    assert!(fix.sql.is_none());
    assert!(
        fix.summary.contains("Set slow_query_log to ON, long_query_time to 1 and log_output to FILE,TABLE in the instance's database flags"),
        "{}",
        fix.summary
    );
    // MY-10: MySQL's lock time is the same either way; MariaDB's, written to a table, is the whole logged run.
    assert_eq!(fix.cost, None);
    {
        let server = &mut my.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(None, owner).unwrap()
    };
    my.server.product = "MariaDB".into();
    let fix = found(&check_config(&my), "config:slow_query_log").cloned().unwrap().base.fix.unwrap();
    let cost = fix.cost.unwrap_or_default();
    assert!(
        cost.starts_with("Written to a table (TABLE in log_output), MariaDB counts the whole run of each statement it logs as that statement's lock time"),
        "{cost}"
    );
    assert!(cost.contains("Leaving TABLE out keeps lock time real"), "{cost}");
}

fn buffer_pool_snapshot(hit: f64, reads: f64) -> Snapshot {
    let mut s = snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    for t in &mut s.tables {
        t.total_bytes = Some(40.0 * 1024.0 * 1024.0 * 1024.0);
    }
    set(&mut s, "innodb_buffer_pool_size", &(8u64 * 1024 * 1024 * 1024).to_string());
    s.pressure = Some(Pressure {
        base: culprit_model::resources::Pressure {
            uptime_hours: Some(72.0),
            signals: vec![
                Signal::new("buffer-pool-hit", "hit", hit, SignalUnit::Percent, SignalScope::SinceStartup),
                Signal::new("buffer-pool-reads", "reads", reads, SignalUnit::PerSecond, SignalScope::SinceStartup),
            ],
            ..Default::default()
        },
        ..Default::default()
    });
    s
}

// C8: a large, mostly cold schema served from memory 99.9% of the time needs no bigger pool; when one is needed,
// no size is proposed without knowing the server's memory.
#[test]
fn buffer_pool_is_graded_on_misses_not_data_size() {
    assert!(buffer_pool_finding(&buffer_pool_snapshot(99.9, 3.0)).is_none());
    let f = buffer_pool_finding(&buffer_pool_snapshot(90.0, 400.0)).unwrap();
    assert_eq!(f.severity, Severity::Low);
    assert!(f.fix.as_ref().unwrap().sql.is_none());
    assert_eq!(buffer_pool_finding(&buffer_pool_snapshot(97.0, 400.0)).unwrap().severity, Severity::Low);
    // MyISAM tables (a primary key that isn't clustered) have no pages in the buffer pool.
    let mut s = buffer_pool_snapshot(90.0, 400.0);
    for i in &mut s.indexes {
        i.is_clustered = false;
    }
    for t in &mut s.tables {
        t.has_primary_key = true;
    }
    assert!(buffer_pool_finding(&s).is_none());
}

// C9: with size-based cleanup on AUTO, Query Store trims itself at 90% and never fills.
#[test]
fn a_query_store_that_cleans_itself_is_never_too_full() {
    let mut s = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    set(&mut s, "query_store_options.current_storage_size_mb", "950");
    set(&mut s, "query_store_options.max_storage_size_mb", "1000");
    set(&mut s, "query_store_options.size_based_cleanup_mode_desc", "AUTO");
    assert!(found(&check_config(&s), "config:query-store-size").is_none());
    set(&mut s, "query_store_options.size_based_cleanup_mode_desc", "OFF");
    assert!(found(&check_config(&s), "config:query-store-size").is_some());
}

// C6: MAXDOP 0 is Microsoft's own advice up to 8 processors; above that the cap fits one NUMA node.
#[test]
fn maxdop_zero_matters_only_on_a_bigger_server() {
    let mut s = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    set(&mut s, "max degree of parallelism", "0");
    set(&mut s, "MAXDOP", "0");
    s.pressure = None;
    assert!(found(&check_config(&s), "config:maxdop").is_none(), "unknown processor count: nothing to judge");
    s.pressure = Some(Pressure {
        base: culprit_model::resources::Pressure { cpus: Some(4.0), numa_nodes: Some(1.0), ..Default::default() },
        ..Default::default()
    });
    assert!(found(&check_config(&s), "config:maxdop").is_none(), "4 processors: MAXDOP 0 is fine");
    s.pressure = Some(Pressure {
        base: culprit_model::resources::Pressure { cpus: Some(24.0), numa_nodes: Some(2.0), ..Default::default() },
        ..Default::default()
    });
    let f = found(&check_config(&s), "config:maxdop").cloned().unwrap();
    assert!(f.title.contains("all 24 processors"), "{}", f.title);
    assert!(granted_fix(&s, f.fix.as_ref().unwrap()).unwrap().contains("MAXDOP = 8"));
    s.pressure = Some(Pressure {
        base: culprit_model::resources::Pressure { cpus: Some(12.0), numa_nodes: Some(2.0), ..Default::default() },
        ..Default::default()
    });
    let findings = check_config(&s);
    let fix = found(&findings, "config:maxdop").unwrap().fix.as_ref().unwrap();
    assert!(granted_fix(&s, fix).unwrap().contains("MAXDOP = 6"));
}

// C16: only big tables that churn and follow the server's factor; the title says the factor in use.
#[test]
fn autovacuum_scale_skips_append_only_tables_and_their_own_settings() {
    let mut s = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    set(&mut s, "autovacuum_vacuum_scale_factor", "0.3");
    record_settings_acquisition(&mut s, true);
    for t in &mut s.tables {
        t.rows = Some(1_000.0);
    }
    let t = &mut s.tables[0];
    t.rows = Some(20_000_000.0);
    t.updates = Some(0.0);
    t.deletes = Some(0.0);
    assert!(found(&check_config(&s), "config:autovacuum-scale").is_none(), "append-only: no dead rows to wait for");
    s.tables[0].updates = Some(2_000_000.0);
    let f = found(&check_config(&s), "config:autovacuum-scale").cloned().unwrap();
    assert!(f.title.starts_with("Autovacuum waits for 30% of"), "{}", f.title);
    s.tables[0].storage = Some(culprit_model::catalog::TableStorage {
        options: vec!["autovacuum_vacuum_scale_factor=0.01".into()],
        ..Default::default()
    });
    assert!(found(&check_config(&s), "config:autovacuum-scale").is_none(), "it has its own factor");
}

#[test]
fn a_configuration_value_cannot_stand_in_for_eviction_evidence() {
    let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    set(&mut snapshot, "pg_stat_statements.max", "5000");
    set(&mut snapshot, "pg_stat_statements.dealloc", "9007199254740993");
    assert!(found(&check_config(&snapshot), "config:pg_stat_statements.max").is_none());
    assert!(crate::analysis::history::counters(&snapshot).unwrap().evictions.is_none());
}

#[test]
fn one_eviction_above_the_exact_float_range_stays_visible_only_on_its_own_clock() {
    use culprit_model::Counter;
    let reading = |at: &str, count| {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        snapshot.taken_at = at.into();
        let workload = snapshot.workload.as_mut().unwrap();
        workload.window_start = Some("2023-04-17T10:00:21Z".into());
        workload.eviction_rounds = Some(Counter::new(count));
        set(&mut snapshot, "pg_stat_statements.max", "5000");
        snapshot
    };
    let before = reading("2026-10-09T11:54:21Z", 9_007_199_254_740_992);
    let mut now = reading("2026-10-11T11:54:21Z", 9_007_199_254_740_993);
    now.evictions_before = crate::analysis::history::eviction_comparison(&before, &now);
    let diagnosis =
        |snapshot: &Snapshot| found(&check_config(snapshot), "config:pg_stat_statements.max").cloned().unwrap();
    let finding = diagnosis(&now);
    assert_eq!(finding.metrics[1].value, 1.0);
    assert!(finding.verify.iter().any(|step| step.contains("9007199254740993")));
    now.evictions_before.as_mut().unwrap().reference.database = None;
    let lifetime = diagnosis(&now);
    assert_eq!(lifetime.metrics.len() + 1, finding.metrics.len());
    now.workload.as_mut().unwrap().windowed = true;
    assert!(found(&check_config(&now), "config:pg_stat_statements.max").is_none());
}

// C7: ALTER SYSTEM is refused on managed PostgreSQL; never propose a smaller pg_stat_statements.max.
#[test]
fn postgres_settings_are_worded_where_they_run() {
    let mut s = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    set(&mut s, "autovacuum", "off");
    s.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::new(40));
    set(&mut s, "pg_stat_statements.max", "50000");
    record_settings_acquisition(&mut s, true);
    let out = check_config(&s);
    let fix = found(&out, "config:autovacuum").unwrap().fix.as_ref().unwrap();
    assert!(granted_fix(&s, fix).unwrap().starts_with("ALTER SYSTEM SET autovacuum"));
    let max = found(&out, "config:pg_stat_statements.max").unwrap().fix.clone().unwrap();
    assert!(granted_fix(&s, &max).unwrap().contains("pg_stat_statements.max = 100000"));
    {
        let server = &mut s.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::AzureDatabase), owner).unwrap()
    };
    let fix = found(&check_config(&s), "config:autovacuum").unwrap().fix.clone().unwrap();
    assert!(fix.sql.is_none() && fix.summary.contains("server parameters"), "{}", fix.summary);
}

// C7: with performance_schema off on RDS, the fix is the parameter group, not SET GLOBAL and my.cnf.
#[test]
fn mysql_restart_settings_on_a_managed_server() {
    let mut s = snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    set(&mut s, "performance_schema", "OFF");
    set(&mut s, "slow_query_log", "OFF");
    let fix = found(&check_config(&s), "config:performance_schema").unwrap().fix.clone().unwrap();
    assert!(granted_fix(&s, &fix).unwrap().contains("[mysqld]\nperformance_schema = ON"));
    {
        let server = &mut s.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::AmazonRds), owner).unwrap()
    };
    let fix = found(&check_config(&s), "config:performance_schema").unwrap().fix.clone().unwrap();
    assert!(fix.sql.is_none(), "{:?}", fix.sql);
    assert!(fix.summary.contains("in the instance's DB parameter group"), "{}", fix.summary);
    assert!(fix.summary.contains("after a reboot"));
    // Where the setting is set is a sentence of its own in each language: German's keeps its capitals.
    culprit_model::i18n::scope("de", || {
        let fix = found(&check_config(&s), "config:performance_schema").unwrap().fix.clone().unwrap();
        assert!(fix.summary.contains("zu erhalten: Setzen Sie performance_schema in "), "{}", fix.summary);
    });
}

#[test]
fn sqlite_rows_that_break_a_foreign_key_are_named_and_a_shared_copy_hides_their_ids() {
    use culprit_protocol::own_scan::ScanFacts;
    use culprit_sqlite_knowledge::{
        evidence::SqliteFact,
        foreign_keys::{BrokenForeignKey, BrokenForeignKeys},
    };
    let mut s = fixture("sqlite-demo.json");
    assert!(found(&check_config(&s), "config:sqlite-foreign-keys").is_none(), "declared keys alone are no problem");
    let key = BrokenForeignKey {
        table: "orders".into(),
        columns: vec!["customer_id".into()],
        parent: "customers".into(),
        rows: 2,
        more: false,
        row_ids: vec!["4711".into(), "4712".into()],
    };
    let broken = BrokenForeignKeys { keys: vec![key] };
    s.set_own_fact(SqliteFact::BrokenForeignKeys(Box::new(broken)).into()).unwrap();
    let finding = found(&check_config(&s), "config:sqlite-foreign-keys").unwrap().clone();
    assert_eq!(finding.severity, Severity::Medium);
    assert!(serde_json::to_string(&finding).unwrap().contains("4711, 4712"), "{finding:?}");
    let sql = granted_fix(&s, finding.fix.as_ref().unwrap()).unwrap();
    assert!(sql.contains("PRAGMA foreign_key_check"), "{sql}");

    let shared = crate::test_support::shared(&s);
    let text = serde_json::to_string(&shared).unwrap();
    assert!(!text.contains("4711") && text.contains("customer_id"), "a row ID can be a key's value");
    let keys = &ScanFacts::<SqliteFact>::facts(&shared).find_map(SqliteFact::broken_foreign_keys).unwrap().keys;
    assert_eq!((keys[0].rows, keys[0].table.as_str()), (2, "orders"));
}

#[test]
fn postgres_wal_buffers_full_and_mysql_buffer_pool_wait_free() {
    let mut pg = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let filled = culprit_model::resources::Signal::new(
        "wal-buffers-full",
        "WAL buffer full writes",
        30_000.0,
        culprit_model::resources::SignalUnit::Count,
        culprit_model::waits::SignalScope::SinceStartup,
    );
    set(&mut pg, "wal_buffers", "16MB");
    // PostgreSQL doesn't say how long it runs. The counter has a time of its own, and without it nobody knows the rate.
    for (counted, is_found) in [(None, false), (Some(24.0), true), (Some(48.0), false)] {
        pg.pressure.get_or_insert_with(Default::default).signals = vec![filled.clone().counted_for(counted)];
        assert_eq!(found(&check_config(&pg), "config:wal_buffers").is_some(), is_found, "{counted:?}");
    }
    pg.pressure.as_mut().unwrap().signals = vec![filled.counted_for(Some(24.0))];
    let out = check_config(&pg);
    let f = found(&out, "config:wal_buffers").expect("wal_buffers finding");
    assert!(f.title.contains("WAL buffers filled 30K times"), "{}", f.title);
    assert!(granted_fix(&pg, f.fix.as_ref().unwrap()).unwrap().contains("wal_buffers = '64MB'"));
    set(&mut pg, "wal_buffers", "64MB");
    assert!(found(&check_config(&pg), "config:wal_buffers").is_none());

    let mut my = snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    my.pressure.get_or_insert_with(Default::default).uptime_hours = Some(24.0);
    my.pressure.as_mut().unwrap().signals.push(culprit_model::resources::Signal::new(
        "buffer-pool-wait-free",
        "Buffer pool free-page waits",
        500.0,
        culprit_model::resources::SignalUnit::Count,
        culprit_model::waits::SignalScope::SinceStartup,
    ));
    let out = check_config(&my);
    let f = found(&out, "config:innodb_buffer_pool_wait_free").expect("innodb_buffer_pool_wait_free finding");
    assert!(f.title.contains("Queries waited 500 times for a clean buffer-pool page"), "{}", f.title);
}

#[test]
fn postgres_config_uses_the_same_settings_role_not_probe_replica_or_session_permission() {
    for writable in [true, false] {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        set(&mut snapshot, "autovacuum", "off");
        set(&mut snapshot, culprit_model::catalog::REPLICA_SETTING, if writable { "standby" } else { "primary" });
        snapshot.server.read_only_session = writable;
        record_settings_acquisition(&mut snapshot, writable);
        let original = serde_json::to_vec(&crate::facts::postgres::scan::settings(&snapshot)).unwrap();
        let findings = check_config(&snapshot);
        assert_eq!(found(&findings, "config:autovacuum").is_some(), writable);
        assert_eq!(snapshot.setting("autovacuum").unwrap().value, "off");
        let saved = serde_json::to_vec(&snapshot).unwrap();
        let restored: Snapshot = serde_json::from_slice(&saved).unwrap();
        assert_eq!(found(&check_config(&restored), "config:autovacuum").is_some(), writable);
        assert_eq!(serde_json::to_vec(&crate::facts::postgres::scan::settings(&restored)).unwrap(), original);
    }
}

#[test]
fn flat_unknown_foreign_and_changed_settings_cannot_manufacture_primary_maintenance_advice() {
    use culprit_postgres_knowledge::settings::cohort::{
        PostgresSettingsAcquisition, PostgresSettingsAcquisitionGap, PostgresSettingsAdviceLimit, PostgresSettingsRead,
    };
    let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    set(&mut snapshot, "autovacuum", "off");
    assert!(found(&check_config(&snapshot), "config:autovacuum").is_none());
    record_settings_acquisition(&mut snapshot, true);
    // The raw native row, rather than independently edited display text, decides the case.
    set_observed_postgres_setting(&mut snapshot, "autovacuum", "on");
    assert!(found(&check_config(&snapshot), "config:autovacuum").is_none());
    set_observed_postgres_setting(&mut snapshot, "autovacuum", "future_mode");
    assert!(found(&check_config(&snapshot), "config:autovacuum").is_none());
    set_observed_postgres_setting(&mut snapshot, "autovacuum", "off");
    let PostgresSettingsAcquisition::Completed { context } =
        &crate::facts::postgres::scan::settings(&snapshot).unwrap().acquisition
    else {
        panic!()
    };
    let before = context.clone();
    let mut after = context.clone();
    after.database_writable = Some(false);
    crate::facts::postgres::scan::settings_mut(&mut snapshot).unwrap().acquisition =
        PostgresSettingsAcquisition::Unqualified {
            before: Some(before),
            after: Some(after),
            reason: PostgresSettingsAcquisitionGap::SourceChanged,
        };
    assert!(found(&check_config(&snapshot), "config:autovacuum").is_none());
    let read = crate::facts::postgres::scan::settings(&snapshot);
    let advice = PostgresSettingsRead::advice(read, snapshot.identity.as_ref());
    assert!(advice.limitations.contains(&PostgresSettingsAdviceLimit::UnqualifiedAcquisition));
    assert!(matches!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::evidence::assess_in(
                &[
                    culprit_check_kit::evidence::requirements::Requirement::Settings,
                    culprit_check_kit::evidence::requirements::Requirement::ConfigurationApplicability,
                ],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        culprit_model::check_evidence::CheckEvidence::Insufficient(_)
    ));
}

fn set_observed_postgres_setting(snapshot: &mut Snapshot, name: &str, value: &str) {
    let read = crate::facts::postgres::scan::settings_mut(snapshot).expect("recorded native settings");
    let setting = read.observations.iter_mut().find(|setting| setting.name == name).expect("recorded setting");
    setting.value_in_use = Some(value.into());
}
