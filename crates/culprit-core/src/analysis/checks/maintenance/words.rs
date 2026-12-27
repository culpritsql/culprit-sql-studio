//! What each maintenance finding says, word for word, in every shape it takes: its messages come from
//! locales/en.json, and moving them there must not change a word of English.

use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::pressure::words::pin;
use crate::analysis::checks::{builtins, test_own_run};
use crate::analysis::waits::snapshot_with;
use culprit_model::catalog::TableStorage;
use culprit_model::{
    catalog::{Setting, StatisticsInfo},
    resources::{CleanupHolder, OpenTransaction},
};
use culprit_postgres_knowledge::{dead_rows, maintenance::FreezeAge};

fn set(s: &mut Snapshot, name: &str, value: &str) {
    s.settings.retain(|x| x.name != name);
    s.settings.push(Setting { name: name.into(), value: value.into(), default_value: None, scope: "server".into() });
}

fn table<'a>(s: &'a mut Snapshot, name: &str) -> &'a mut crate::TableStat {
    s.tables.iter_mut().find(|t| t.name == name).expect("a demo table")
}

fn options(t: &mut crate::TableStat, options: &[&str]) {
    t.storage.get_or_insert_with(TableStorage::default).options = options.iter().map(|o| o.to_string()).collect();
}

fn holder(s: &mut Snapshot, t: OpenTransaction) {
    crate::analysis::retention_fixture::install(s, t);
}

fn session(behind: f64) -> OpenTransaction {
    OpenTransaction {
        session: "4242".into(),
        seconds: 7200.0,
        activity: culprit_model::resources::TransactionActivity::IdleInTransaction,
        state: Some("idle in transaction".into()),
        holder: CleanupHolder::Session,
        xid_age: Some(behind),
        ..OpenTransaction::default()
    }
}

#[test]
fn every_maintenance_check_describes_itself() {
    // Each engine lists its own ones, so take all that run after the statements and before the settings.
    let roster = culprit_portable_roster::builtin_roster();
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    let said: Vec<String> = builtins()
        .map(|check| check.info_in(engines))
        .skip_while(|info| info.id != "clickhouse-health")
        .take_while(|info| info.id != "config")
        .map(|info| format!("{}: {}: {}", info.id, info.title, info.description))
        .collect();
    pin(vec![("infos", said.join("\n"))], INFOS);
}

fn said_slot(id: &str, snapshot: &Snapshot) -> String {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    let check = crate::analysis::all().into_iter().find(|check| check.info_in(engines).id == id).unwrap();
    let findings = check.run_in(snapshot, access, engines.plans()).unwrap();
    assert!(!findings.is_empty(), "{id} found nothing");
    findings
        .iter()
        .map(|finding| crate::analysis::checks::pressure::words::words(snapshot, finding))
        .collect::<Vec<_>>()
        .join("\n--\n")
}

#[test]
fn multixact_age_words() {
    let ages = |ages: &[(f64, Option<f64>)]| {
        let mut s = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        crate::analysis::postgres_settings_fixture::set_multixacts(
            &mut s,
            ages.iter()
                .enumerate()
                .map(|(i, (age, max))| FreezeAge {
                    subject: format!("table public.t{i}"),
                    age: *age,
                    freeze_max_age: *max,
                })
                .collect(),
        );
        said_slot("multixact-age", &s)
    };
    pin(
        vec![
            ("high", ages(&[(1_300_000_000.0, Some(400_000_000.0))])),
            ("medium", ages(&[(600_000_000.0, Some(400_000_000.0)), (900_000_000.0, Some(400_000_000.0))])),
        ],
        MULTIXACT_AGE,
    );
}

#[test]
fn xid_age_words() {
    let aged = |age: f64, freeze_max: Option<&str>, t: Option<OpenTransaction>| {
        let mut s = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        set(&mut s, "datfrozenxid_age", &format!("{age}"));
        if let Some(m) = freeze_max {
            set(&mut s, "autovacuum_freeze_max_age", m);
        }
        if let Some(t) = t {
            holder(&mut s, t);
        }
        s
    };
    let mut no_tables = aged(600_000_000.0, None, None);
    no_tables.tables.iter_mut().for_each(|t| t.xid_age = None);
    let prepared = OpenTransaction {
        session: "tx-17".into(),
        holder: CleanupHolder::PreparedTransaction,
        xid_age: Some(2_000.0),
        ..OpenTransaction::default()
    };
    let slot = OpenTransaction {
        session: "standby_1".into(),
        holder: CleanupHolder::ReplicationSlot,
        xid_age: Some(90_000_000.0),
        ..OpenTransaction::default()
    };
    pin(
        vec![
            ("behind", said_slot("xid-age", &aged(1_300_000_000.0, Some("200000000"), Some(session(5_000_000.0))))),
            ("no-tables", said_slot("xid-age", &no_tables)),
            ("prepared", said_slot("xid-age", &aged(1_600_000_000.0, Some("1500000000"), Some(prepared)))),
            ("slot", said_slot("xid-age", &aged(1_300_000_000.0, Some("1500000000"), Some(slot)))),
        ],
        XID_AGE,
    );
}

#[test]
fn registered_freeze_checks_replay_and_preserve_unavailable_evidence() {
    use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
    use crate::synthesis_report::RetainedReportParts;

    let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    set(&mut snapshot, "datfrozenxid_age", "1300000000");
    crate::analysis::postgres_settings_fixture::set_multixacts(
        &mut snapshot,
        vec![FreezeAge {
            subject: "table public.orders".into(),
            age: 1_300_000_000.0,
            freeze_max_age: Some(400_000_000.0),
        }],
    );
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let slots = culprit_check_kit::Contributions::default();
    let pipeline = crate::analysis::Pipeline::builtin();
    let live = |snapshot| pipeline.run_with_contributions(snapshot, &roster, owner, &slots).unwrap();
    let replay = |snapshot| {
        culprit_protocol::assemble_report::<RetainedReportParts, _>(
            ReportInput { snapshot, roster: &roster, owner, contributions: &slots },
            |input| pipeline.build(input),
        )
        .unwrap()
    };
    let findings = |report: &crate::Report| {
        report
            .findings
            .iter()
            .filter(|finding| matches!(finding.check.as_str(), "xid-age" | "multixact-age"))
            .map(|finding| serde_json::to_value(finding).unwrap())
            .collect::<Vec<_>>()
    };
    let observed = findings(&live(snapshot.clone()));
    assert_eq!(observed.len(), 2);
    assert_eq!(observed, findings(&replay(snapshot.clone())));

    snapshot.sources.retain(|source| source.source != culprit_postgres_knowledge::scan_sources::MULTIXACTS.name);
    snapshot.sources.push(culprit_model::coverage::SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_postgres_knowledge::scan_sources::MULTIXACTS.name)
            .expect("a valid source identifier"),
        state: culprit_model::coverage::SourceState::Unavailable,
        reason: None,
    });
    crate::analysis::postgres_settings_fixture::set_multixacts(&mut snapshot, vec![]);
    let denied = replay(snapshot);
    assert_eq!(findings(&denied).len(), 1);
    let status = denied.assessments.iter().find(|assessment| assessment.check == "multixact-age").unwrap().status;
    assert_eq!(status, culprit_model::check_evidence::CheckStatus::Unavailable);
}

#[test]
fn registered_dead_rows_replay_keeps_the_qualified_holder() {
    use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
    use crate::synthesis_report::RetainedReportParts;

    let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let orders = table(&mut snapshot, "orders");
    orders.dead_rows = Some(1_000_000.0);
    orders.last_vacuum = None;
    holder(&mut snapshot, session(5_000_000.0));
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    let pipeline = crate::analysis::Pipeline::builtin();
    let replay = |snapshot| {
        culprit_protocol::assemble_report::<RetainedReportParts, _>(
            ReportInput { snapshot, roster: &roster, owner, contributions: &contributions },
            |input| pipeline.build(input),
        )
        .unwrap()
    };
    let select = |report: crate::Report| report.findings.into_iter().find(|f| f.id == "dead-rows:public.orders");
    let live = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &contributions).unwrap();
    let observed = select(live).unwrap();
    assert!(observed.summary.contains("session 4242"));
    assert!(observed.fix.as_ref().unwrap().sql.is_none());
    assert_eq!(
        serde_json::to_value(observed).unwrap(),
        serde_json::to_value(select(replay(snapshot.clone())).unwrap()).unwrap()
    );
    for absent_or_zero in [None, Some(0.0)] {
        table(&mut snapshot, "orders").dead_rows = absent_or_zero;
        assert!(select(replay(snapshot.clone())).is_none());
    }
}

#[test]
fn scale_advice_requires_measured_churn_and_preserves_independent_analyze_policy() {
    let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let orders = table(&mut snapshot, "orders");
    orders.rows = Some(6_000_000.0);
    orders.dead_rows = None;
    orders.updates = None;
    orders.deletes = None;
    options(orders, &["autovacuum_analyze_scale_factor=0.001"]);
    let scale = |snapshot: &Snapshot| {
        test_own_run(&dead_rows::DECLARATION, snapshot)
            .into_iter()
            .find(|f| f.id == "dead-rows:scale-factor:public.orders")
    };
    assert!(scale(&snapshot).is_none());
    table(&mut snapshot, "orders").updates = Some(250_000.0);
    let finding = scale(&snapshot).unwrap();
    assert!(!finding.metrics.iter().any(|metric| metric.key == "check.dead_rows.metric.dead"));
    assert_eq!(
        crate::test_support::granted_fix(&snapshot, finding.fix.as_ref().unwrap()).as_deref(),
        Some("ALTER TABLE public.orders SET (autovacuum_vacuum_scale_factor = 0.01);")
    );

    table(&mut snapshot, "orders").dead_rows = Some(0.0);
    let finding = scale(&snapshot).unwrap();
    let dead = finding.metrics.iter().find(|metric| metric.key == "check.dead_rows.metric.dead").unwrap();
    assert_eq!(dead.value, 0.0);
    set(&mut snapshot, "autovacuum_vacuum_max_threshold", "60000");
    assert!(scale(&snapshot).is_none());
    set(&mut snapshot, "autovacuum_vacuum_max_threshold", "-1");
    assert!(scale(&snapshot).is_some());
    set(&mut snapshot, "autovacuum", "off");
    assert!(scale(&snapshot).is_none());
}

#[test]
fn disabled_autovacuum_reports_only_measured_row_counts_including_zero() {
    let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    options(table(&mut snapshot, "products"), &["autovacuum_enabled=false"]);
    for (live, dead) in [(None, Some(0.0)), (Some(0.0), None), (None, None)] {
        let products = table(&mut snapshot, "products");
        (products.rows, products.dead_rows) = (live, dead);
        let finding = test_own_run(&dead_rows::DECLARATION, &snapshot)
            .into_iter()
            .find(|finding| finding.id == "dead-rows:autovacuum-disabled:public.products")
            .unwrap();
        let metric = |key: &str| finding.metrics.iter().find(|metric| metric.key == key).map(|metric| metric.value);
        assert_eq!(metric("check.dead_rows.metric.live"), live);
        assert_eq!(metric("check.dead_rows.metric.dead"), dead);
    }
}

#[test]
fn dead_rows_words() {
    let orders = |last_vacuum: Option<&str>, storage: &[&str]| {
        let mut s = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        let t = table(&mut s, "orders");
        t.dead_rows = Some(1_000_000.0);
        t.last_vacuum = last_vacuum.map(str::to_string);
        if !storage.is_empty() {
            options(t, storage);
        }
        s
    };
    let mut held = orders(Some("2026-10-09T11:54:21Z"), &[]);
    holder(&mut held, session(5_000_000.0));
    let mut scale = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let t = table(&mut scale, "events");
    (t.rows, t.dead_rows) = (Some(6_000_000.0), Some(200_000.0));
    let t = table(&mut scale, "customers");
    (t.rows, t.dead_rows, t.updates, t.deletes) = (Some(5_500_000.0), Some(0.0), Some(300_000.0), Some(0.0));
    let mut disabled = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    options(table(&mut disabled, "products"), &["autovacuum_enabled=false"]);
    options(table(&mut disabled, "customers"), &["toast.autovacuum_enabled=off"]);
    pin(
        vec![
            ("behind", said_slot("dead-rows", &orders(None, &[]))),
            ("held", said_slot("dead-rows", &held)),
            ("recent", said_slot("dead-rows", &orders(Some("2026-10-11T11:24:21Z"), &[]))),
            ("off", said_slot("dead-rows", &orders(Some("2026-10-12T00:00:00Z"), &["autovacuum_enabled=false"]))),
            ("low-factor", said_slot("dead-rows", &orders(None, &["autovacuum_vacuum_scale_factor=0.01"]))),
            (
                "low-factor-off",
                said_slot(
                    "dead-rows",
                    &orders(None, &["autovacuum_vacuum_scale_factor=0.01", "autovacuum_enabled=off"]),
                ),
            ),
            ("scale-factor", said_slot("dead-rows", &scale)),
            ("disabled", said_slot("dead-rows", &disabled)),
        ],
        DEAD_ROWS,
    );
}

fn stat(table: &str, name: &str, at: Option<&str>, rows: f64, modifications: f64) -> StatisticsInfo {
    StatisticsInfo {
        schema: "shop".into(),
        table: table.into(),
        name: name.into(),
        last_updated: at.map(str::to_string),
        rows: Some(rows),
        rows_sampled: Some(rows),
        modifications: Some(modifications),
        auto_created: true,
    }
}

#[test]
fn stale_stats_words() {
    let mssql = |auto: bool, stats: Vec<StatisticsInfo>| {
        let mut s = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        s.statistics = stats;
        if !auto {
            s.settings.iter_mut().find(|row| row.name == "is_auto_update_stats_on").unwrap().value = "0".into();
        }
        said_slot("stale-stats", &s)
    };
    let products = |name: &str, at: Option<&str>, mods: f64| stat("products", name, at, 20_000.0, mods);
    let mut pg = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    set(&mut pg, "autovacuum_analyze_threshold", "50");
    let t = table(&mut pg, "orders");
    (t.modifications_since_analyze, t.last_analyze) = (Some(1_500_000.0), Some("2026-10-01T00:00:00Z".into()));
    let t = table(&mut pg, "customers");
    (t.modifications_since_analyze, t.last_analyze) = (Some(100_000.0), None);
    pin(
        vec![
            ("auto", mssql(true, vec![products("st_products", Some("2026-10-01T00:00:00Z"), 15_000.0)])),
            ("auto-undated", mssql(true, vec![products("st_products", None, 15_000.0)])),
            (
                "auto-two",
                mssql(
                    true,
                    vec![
                        products("st_a", Some("2026-10-13T09:00:00Z"), 8_000.0),
                        products("st_b", Some("2026-09-08T02:00:00Z"), 26_000.0),
                    ],
                ),
            ),
            (
                "auto-three",
                mssql(
                    true,
                    vec![
                        products("st_a", Some("2026-10-13T09:00:00Z"), 26_000.0),
                        products("st_b", None, 8_000.0),
                        products("st_c", Some("2026-09-08T02:00:00Z"), 6_000.0),
                    ],
                ),
            ),
            (
                "manual-hot",
                mssql(
                    false,
                    vec![stat("customers", "st_customers", Some("2026-10-01T00:00:00Z"), 200_000.0, 150_000.0)],
                ),
            ),
            (
                "manual",
                mssql(
                    false,
                    vec![stat("ticket_events", "st_events", Some("2026-10-01T00:00:00Z"), 800_000.0, 300_000.0)],
                ),
            ),
            ("postgres", said_slot("stale-stats", &pg)),
        ],
        STALE_STATS,
    );
}

// What each scenario said before its words moved to locales/en.json, which they must still say.
const INFOS: &[(&str, &str)] = &[(
    "infos",
    r#"clickhouse-health: ClickHouse operational failures: Initial query exceptions, failed mutations, replica faults and rejected asynchronous inserts recorded by the observed node.
disk-space: Free disk space: Reports local disks that are at least 80% full, and earlier ones that the last days show filling up. From 95% on somebody has to act.
part-limit: Too many parts: Reports tables with so many active parts in one partition that inserts wait or soon fail. If the last days show that a table gets there within a week, it's reported earlier.
stale-stats: Stale statistics: Tables whose optimizer statistics are far behind their data, which leads to bad row estimates and plans.
heap-table: Large tables without a clustered index: Heaps grow forwarded records and can't be read in key order; most OLTP tables should be clustered.
dead-rows: Dead rows and lagging autovacuum: Tables carrying many dead tuples, which bloat storage and slow scans.
xid-age: Transaction ID wraparound risk: Transaction ID age approaching the point where PostgreSQL stops accepting writes to protect data.
multixact-age: MultiXact wraparound risk: The independent PostgreSQL MultiXact age limit, which can reject row-locking writes even when ordinary transaction ID age is healthy."#,
)];
const MULTIXACT_AGE: &[(&str, &str)] = &[
    (
        "high",
        r#"multixact-age:demo · High · High · OptionalImprovement · score 45.00
title: MultiXact IDs are 1.3B old in table public.t0
summary: MultiXact IDs track shared row locks and have their own wraparound limit, independent of ordinary transaction IDs. If vacuum cannot advance them, PostgreSQL eventually rejects writes that require a new MultiXact. A healthy XID-age result does not rule this out. This observation is the current age, not a forecast of time remaining.
impact: 1.3B IDs old
metric: MultiXact age
metric: Oldest observed subject: table public.t0
fix: Inspect aggressive vacuum progress and transactions holding row locks, then vacuum the oldest affected tables under an operational plan. MultiXact cleanup differs from XID cleanup: replication slots do not directly retain MultiXacts, so removing slots is not a fix for this age.
cost: Aggressive vacuum adds I/O and must finish to advance the oldest age; inspect locks and capacity before scheduling it.
verify: Re-scan and confirm mxid_age(datminmxid) and the oldest tables' mxid_age(relminmxid) fall. Verify row-locking writes proceed and later vacuum cycles keep age controlled."#,
    ),
    (
        "medium",
        r#"multixact-age:demo · Medium · High · OptionalImprovement · score 22.00
title: MultiXact IDs are 900.0M old in table public.t1
summary: MultiXact IDs track shared row locks and have their own wraparound limit, independent of ordinary transaction IDs. If vacuum cannot advance them, PostgreSQL eventually rejects writes that require a new MultiXact. A healthy XID-age result does not rule this out. This observation is the current age, not a forecast of time remaining.
impact: 900.0M IDs old
metric: MultiXact age
metric: Oldest observed subject: table public.t1
fix: Inspect aggressive vacuum progress and transactions holding row locks, then vacuum the oldest affected tables under an operational plan. MultiXact cleanup differs from XID cleanup: replication slots do not directly retain MultiXacts, so removing slots is not a fix for this age.
cost: Aggressive vacuum adds I/O and must finish to advance the oldest age; inspect locks and capacity before scheduling it.
verify: Re-scan and confirm mxid_age(datminmxid) and the oldest tables' mxid_age(relminmxid) fall. Verify row-locking writes proceed and later vacuum cycles keep age controlled."#,
    ),
];
const XID_AGE: &[(&str, &str)] = &[
    (
        "behind",
        r#"xid-age:demo · High · High · OptionalImprovement · score 70.00
title: Transaction IDs are 65% of the way to wraparound
summary: The oldest unfrozen transaction ID in this database is 1.3B transactions old. Autovacuum starts freezing a table at autovacuum_freeze_max_age (200.0M), and this is 6.5 times that: freezing isn't keeping up. Cleanup retainers were observed in this scan (session 4242, 5.0M transactions behind). Inspect their native horizons alongside VACUUM progress. At about 2 billion PostgreSQL stops accepting writes until a full vacuum completes. 700.0M transactions remain.
impact: 700.0M left
metric: Transaction ID age
metric: Remaining before wraparound
metric: Oldest table: public.customers
metric: Oldest cleanup holder: session 4242, 5.0M transactions behind
fix: Freeze the oldest tables first, and look for what holds vacuum back: long-running or idle-in-transaction sessions, abandoned replication slots, or prepared transactions.
sql: VACUUM (FREEZE, VERBOSE) public.customers;
cost: A freeze vacuum reads the whole table; it doesn't block reads or writes."#,
    ),
    (
        "no-tables",
        r#"xid-age:demo · Low · High · OptionalImprovement · score 8.00
title: Transaction IDs are 30% of the way to wraparound
summary: The oldest unfrozen transaction ID in this database is 600.0M transactions old. At about 2 billion PostgreSQL stops accepting writes until a full vacuum completes. 1.4B transactions remain.
impact: 1.4B left
metric: Transaction ID age
metric: Remaining before wraparound
fix: Freeze the oldest tables first, and look for what holds vacuum back: long-running or idle-in-transaction sessions, abandoned replication slots, or prepared transactions.
sql: VACUUM (FREEZE, VERBOSE);
cost: A freeze vacuum reads the whole table; it doesn't block reads or writes."#,
    ),
    (
        "prepared",
        r#"xid-age:demo · High · High · OptionalImprovement · score 95.00
title: Transaction IDs are 80% of the way to wraparound
summary: The oldest unfrozen transaction ID in this database is 1.6B transactions old. Autovacuum starts freezing a table at autovacuum_freeze_max_age (1.5B), and this is 1.1 times that: freezing isn't keeping up. Cleanup retainers were observed in this scan (prepared transaction 'tx-17', 2.0K transactions behind). Inspect their native horizons alongside VACUUM progress. At about 2 billion PostgreSQL stops accepting writes until a full vacuum completes. 400.0M transactions remain.
impact: 400.0M left
metric: Transaction ID age
metric: Remaining before wraparound
metric: Oldest table: public.customers
metric: Oldest cleanup holder: prepared transaction 'tx-17', 2.0K transactions behind
fix: Freeze the oldest tables first, and look for what holds vacuum back: long-running or idle-in-transaction sessions, abandoned replication slots, or prepared transactions.
sql: VACUUM (FREEZE, VERBOSE) public.customers;
cost: A freeze vacuum reads the whole table; it doesn't block reads or writes."#,
    ),
    (
        "slot",
        r#"xid-age:demo · High · High · OptionalImprovement · score 70.00
title: Transaction IDs are 65% of the way to wraparound
summary: The oldest unfrozen transaction ID in this database is 1.3B transactions old. Cleanup retainers were observed in this scan (replication slot 'standby_1', 90.0M transactions behind). Inspect their native horizons alongside VACUUM progress. At about 2 billion PostgreSQL stops accepting writes until a full vacuum completes. 700.0M transactions remain.
impact: 700.0M left
metric: Transaction ID age
metric: Remaining before wraparound
metric: Oldest table: public.customers
metric: Oldest cleanup holder: replication slot 'standby_1', 90.0M transactions behind
fix: Freeze the oldest tables first, and look for what holds vacuum back: long-running or idle-in-transaction sessions, abandoned replication slots, or prepared transactions.
sql: VACUUM (FREEZE, VERBOSE) public.customers;
cost: A freeze vacuum reads the whole table; it doesn't block reads or writes."#,
    ),
];
const DEAD_ROWS: &[(&str, &str)] = &[
    (
        "behind",
        r#"dead-rows:public.orders · Low · High · OptionalImprovement · score 11.33
title: 33% of orders is dead rows
summary: public.orders holds 1.0M dead rows next to 2.0M live ones. Every sequential scan still reads them, indexes still point at them, and the table stays larger than it needs to be. Autovacuum should visit it at about 400K dead rows; it has 2.5 times that, so it is behind. It has never been vacuumed since statistics were reset.
impact: 1.0M dead rows
metric: Dead rows
metric: Live rows
metric: Dead share
metric: Autovacuum trigger
fix: Vacuum it now, and make autovacuum visit this table sooner. If dead rows come back quickly, look for long-running transactions in Live: they stop vacuum from cleaning up.
sql: VACUUM (ANALYZE) public.orders;
ALTER TABLE public.orders SET (autovacuum_vacuum_scale_factor = 0.02);
cost: VACUUM doesn't block reads or writes; it does add I/O while it runs.
verify: Re-scan after VACUUM (ANALYZE): the dead-row count should fall below the table's autovacuum trigger, the last analyze time should be newer, and changes since analyze should fall. Check again after representative writes to confirm autovacuum keeps the dead-row count near its trigger rather than letting the backlog return."#,
    ),
    (
        "held",
        r#"dead-rows:public.orders · Low · High · OptionalImprovement · score 11.33
title: 33% of orders is dead rows
summary: public.orders holds 1.0M dead rows next to 2.0M live ones. Every sequential scan still reads them, indexes still point at them, and the table stays larger than it needs to be. Cleanup retainers were observed in this scan (session 4242, 5.0M transactions behind). They can prevent removal of some dead rows; this count does not establish how many they retain. Check the retainers and vacuum progress before changing maintenance. It was last vacuumed 2.0 days ago.
impact: 1.0M dead rows
metric: Dead rows
metric: Live rows
metric: Dead share
metric: Autovacuum trigger
fix: Inspect the observed cleanup holder and vacuum progress. Finish a transaction only after checking its owner and purpose; a replication consumer or prepared transaction needs its own recovery procedure. Then measure whether vacuum removes the backlog under representative writes.
verify: After safely resolving the cleanup hold and allowing VACUUM to complete, re-scan: the dead-row count should fall below the table's autovacuum trigger, the last analyze time should be newer, and changes since analyze should fall. Check again after representative writes to confirm autovacuum keeps the dead-row count near its trigger rather than letting the backlog return."#,
    ),
    (
        "recent",
        r#"dead-rows:public.orders · Low · High · OptionalImprovement · score 11.33
title: 33% of orders is dead rows
summary: public.orders holds 1.0M dead rows next to 2.0M live ones. Every sequential scan still reads them, indexes still point at them, and the table stays larger than it needs to be. Vacuum ran within the last hour. These rows may have become dead afterwards, or an older snapshot may prevent removal; the scan does not establish which. Compare write activity and the next vacuum before treating this as failed cleanup. It was last vacuumed 30 min ago.
impact: 1.0M dead rows
metric: Dead rows
metric: Live rows
metric: Dead share
metric: Autovacuum trigger
fix: Compare representative writes and the next autovacuum with the dead-row estimate. Inspect vacuum progress and any cleanup holders if the backlog persists. Change per-table maintenance only after establishing that its current settings cannot keep up.
verify: Compare the next completed vacuum under representative writes: the dead-row count should fall below the table's autovacuum trigger, the last analyze time should be newer, and changes since analyze should fall. Check again after representative writes to confirm autovacuum keeps the dead-row count near its trigger rather than letting the backlog return."#,
    ),
    (
        "off",
        r#"dead-rows:public.orders · High · High · OptionalImprovement · score 48.33
title: 33% of orders is dead rows
summary: public.orders holds 1.0M dead rows next to 2.0M live ones. Every sequential scan still reads them, indexes still point at them, and the table stays larger than it needs to be. Autovacuum is off for it, so nothing cleans them up. It was last vacuumed 2026-10-12.
impact: 1.0M dead rows
metric: Dead rows
metric: Live rows
metric: Dead share
fix: Vacuum it now, and make autovacuum visit this table sooner. If dead rows come back quickly, look for long-running transactions in Live: they stop vacuum from cleaning up.
sql: VACUUM (ANALYZE) public.orders;
ALTER TABLE public.orders SET (autovacuum_vacuum_scale_factor = 0.02, autovacuum_enabled = true);
cost: VACUUM doesn't block reads or writes; it does add I/O while it runs.
verify: Re-scan after VACUUM (ANALYZE): the dead-row count should fall below the table's autovacuum trigger, the last analyze time should be newer, and changes since analyze should fall. Check again after representative writes to confirm autovacuum keeps the dead-row count near its trigger rather than letting the backlog return."#,
    ),
    (
        "low-factor",
        r#"dead-rows:public.orders · Low · High · OptionalImprovement · score 11.33
title: 33% of orders is dead rows
summary: public.orders holds 1.0M dead rows next to 2.0M live ones. Every sequential scan still reads them, indexes still point at them, and the table stays larger than it needs to be. Autovacuum should visit it at about 20K dead rows; it has 49.9 times that, so it is behind. It has never been vacuumed since statistics were reset.
impact: 1.0M dead rows
metric: Dead rows
metric: Live rows
metric: Dead share
metric: Autovacuum trigger
fix: Run VACUUM on this table now. If dead rows return quickly, check Live for long-running transactions that could prevent cleanup.
sql: VACUUM (ANALYZE) public.orders;
cost: VACUUM doesn't block reads or writes; it does add I/O while it runs.
verify: Re-scan after VACUUM (ANALYZE): the dead-row count should fall below the table's autovacuum trigger, the last analyze time should be newer, and changes since analyze should fall. Check again after representative writes to confirm autovacuum keeps the dead-row count near its trigger rather than letting the backlog return."#,
    ),
    (
        "low-factor-off",
        r#"dead-rows:public.orders · High · High · OptionalImprovement · score 48.33
title: 33% of orders is dead rows
summary: public.orders holds 1.0M dead rows next to 2.0M live ones. Every sequential scan still reads them, indexes still point at them, and the table stays larger than it needs to be. Autovacuum is off for it, so nothing cleans them up. It has never been vacuumed since statistics were reset.
impact: 1.0M dead rows
metric: Dead rows
metric: Live rows
metric: Dead share
fix: Vacuum it now, and make autovacuum visit this table sooner. If dead rows come back quickly, look for long-running transactions in Live: they stop vacuum from cleaning up.
sql: VACUUM (ANALYZE) public.orders;
ALTER TABLE public.orders SET (autovacuum_enabled = true);
cost: VACUUM doesn't block reads or writes; it does add I/O while it runs.
verify: Re-scan after VACUUM (ANALYZE): the dead-row count should fall below the table's autovacuum trigger, the last analyze time should be newer, and changes since analyze should fall. Check again after representative writes to confirm autovacuum keeps the dead-row count near its trigger rather than letting the backlog return."#,
    ),
    (
        "scale-factor",
        r#"dead-rows:scale-factor:public.events · Low · High · OptionalImprovement · score 8.00
title: events (6.0M rows) waits for 1.2M dead rows before autovacuum starts
summary: public.events has 6.0M live rows. With `autovacuum_vacuum_scale_factor` at 20%, updates and deletes can leave about 1.2M dead rows before autovacuum starts.
impact: trigger 1.2M rows
metric: Live rows
metric: Dead rows
metric: Autovacuum trigger
fix: Lower the vacuum scale factor for public.events so autovacuum can run sooner.
sql: ALTER TABLE public.events SET (autovacuum_vacuum_scale_factor = 0.01);
cost: Setting per-table storage parameters is a fast metadata change and does not rewrite the table.
verify: Scan again and check that the autovacuum threshold for public.events has fallen.
--
dead-rows:scale-factor:public.customers · Low · High · OptionalImprovement · score 8.00
title: customers (5.5M rows) waits for 1.1M dead rows before autovacuum starts
summary: public.customers has 5.5M live rows. With `autovacuum_vacuum_scale_factor` at 20%, updates and deletes can leave about 1.1M dead rows before autovacuum starts.
impact: trigger 1.1M rows
metric: Live rows
metric: Dead rows
metric: Autovacuum trigger
fix: Lower the vacuum scale factor for public.customers so autovacuum can run sooner.
sql: ALTER TABLE public.customers SET (autovacuum_vacuum_scale_factor = 0.01);
cost: Setting per-table storage parameters is a fast metadata change and does not rewrite the table.
verify: Scan again and check that the autovacuum threshold for public.customers has fallen."#,
    ),
    (
        "disabled",
        r#"dead-rows:autovacuum-disabled:public.customers · High · High · NeedsAttention · score 45.00
title: Autovacuum is disabled on the TOAST table of customers (toast.autovacuum_enabled = false)
summary: public.customers has `toast.autovacuum_enabled=off` set. It applies only to its TOAST table, where PostgreSQL keeps large values. While `toast.autovacuum_enabled` is disabled, autovacuum never removes dead rows from the TOAST table, so it grows until someone vacuums it or transaction ID wraparound forces a vacuum. The setting doesn't change how the table's own rows are vacuumed.
impact: toast.autovacuum_enabled = false
metric: Live rows
metric: Dead rows
fix: Re-enable autovacuum on public.customers by resetting `toast.autovacuum_enabled`.
sql: ALTER TABLE public.customers RESET (toast.autovacuum_enabled);
cost: Re-enabling autovacuum schedules a background vacuum pass if dead rows exceed the table's threshold.
verify: Re-scan after resetting `toast.autovacuum_enabled`: `toast.autovacuum_enabled=off` should no longer appear on public.customers.
--
dead-rows:autovacuum-disabled:public.products · Medium · High · NeedsAttention · score 22.00
title: Autovacuum is disabled on products (autovacuum_enabled = false)
summary: public.products has `autovacuum_enabled=false` set in its table storage parameters (`reloptions`). While `autovacuum_enabled` is disabled, PostgreSQL never automatically vacuums dead tuples or updates planner statistics on products, allowing bloat to accumulate until transaction ID wraparound forces an emergency anti-wraparound vacuum.
impact: autovacuum_enabled = false
metric: Live rows
metric: Dead rows
fix: Re-enable autovacuum on public.products by resetting `autovacuum_enabled`.
sql: ALTER TABLE public.products RESET (autovacuum_enabled);
cost: Re-enabling autovacuum schedules a background vacuum pass if dead rows exceed the table's threshold.
verify: Re-scan after resetting `autovacuum_enabled`: `autovacuum_enabled=false` should no longer appear on public.products."#,
    ),
];
const STALE_STATS: &[(&str, &str)] = &[
    (
        "auto",
        r#"stale-stats:shop.products · Low · Medium · Information · score 10.25
title: Statistics on products have 15K recorded changes
summary: 15K changes to shop.products (20K rows) since its statistics were last updated (2026-10-01). Automatic statistics updates are enabled or were not reported disabled. A saved plan's statistics list describes its captured compilation; it does not establish which version later compilations or current executions use. Catalog modification counts alone do not demonstrate a slow plan or justify an immediate refresh.
impact: 15K changes
metric: Changes since update
metric: Rows in table
metric: Statistics: st_products
fix: Inspect current statistics metadata and a newly compiled plan under representative load if this query is slow. Refresh only when that evidence supports it; the historical plan reference is not a request to update statistics now.
verify: Compare the current catalog update time and modification counter with a newly compiled plan's estimates and measured rows. An older saved XML reference may remain after maintenance, and does not prove that the change failed.
caveat: Automatic updates depend on the engine's thresholds and settings, including asynchronous updates and per-statistic NORECOMPUTE; this scan does not establish when every statistic will refresh."#,
    ),
    (
        "auto-undated",
        r#"stale-stats:shop.products · Low · Medium · Information · score 10.25
title: Statistics on products have 15K recorded changes
summary: 15K changes to shop.products (20K rows) since its statistics were last updated. Automatic statistics updates are enabled or were not reported disabled. A saved plan's statistics list describes its captured compilation; it does not establish which version later compilations or current executions use. Catalog modification counts alone do not demonstrate a slow plan or justify an immediate refresh.
impact: 15K changes
metric: Changes since update
metric: Rows in table
metric: Statistics: st_products
fix: Inspect current statistics metadata and a newly compiled plan under representative load if this query is slow. Refresh only when that evidence supports it; the historical plan reference is not a request to update statistics now.
verify: Compare the current catalog update time and modification counter with a newly compiled plan's estimates and measured rows. An older saved XML reference may remain after maintenance, and does not prove that the change failed.
caveat: Automatic updates depend on the engine's thresholds and settings, including asynchronous updates and per-statistic NORECOMPUTE; this scan does not establish when every statistic will refresh."#,
    ),
    (
        "auto-two",
        r#"stale-stats:shop.products · Low · Medium · Information · score 11.90
title: Statistics on products have 26K recorded changes
summary: 26K changes to shop.products (20K rows) since st_b was last updated (2026-09-08), and 8.0K since st_a was (2026-10-13). Automatic statistics updates are enabled or were not reported disabled. A saved plan's statistics list describes its captured compilation; it does not establish which version later compilations or current executions use. Catalog modification counts alone do not demonstrate a slow plan or justify an immediate refresh.
impact: 26K changes
metric: Changes since update
metric: Rows in table
metric: Statistics: st_a and st_b
fix: Inspect current statistics metadata and a newly compiled plan under representative load if this query is slow. Refresh only when that evidence supports it; the historical plan reference is not a request to update statistics now.
verify: Compare the current catalog update time and modification counter with a newly compiled plan's estimates and measured rows. An older saved XML reference may remain after maintenance, and does not prove that the change failed.
caveat: Automatic updates depend on the engine's thresholds and settings, including asynchronous updates and per-statistic NORECOMPUTE; this scan does not establish when every statistic will refresh."#,
    ),
    (
        "auto-three",
        r#"stale-stats:shop.products · Low · Medium · Information · score 11.90
title: Statistics on products have 26K recorded changes
summary: 26K changes to shop.products (20K rows) since st_a was last updated (2026-10-13); the 2 other statistics listed below are past SQL Server's own threshold too. Automatic statistics updates are enabled or were not reported disabled. A saved plan's statistics list describes its captured compilation; it does not establish which version later compilations or current executions use. Catalog modification counts alone do not demonstrate a slow plan or justify an immediate refresh.
impact: 26K changes
metric: Changes since update
metric: Rows in table
metric: Statistics: st_a, st_b and st_c
fix: Inspect current statistics metadata and a newly compiled plan under representative load if this query is slow. Refresh only when that evidence supports it; the historical plan reference is not a request to update statistics now.
verify: Compare the current catalog update time and modification counter with a newly compiled plan's estimates and measured rows. An older saved XML reference may remain after maintenance, and does not prove that the change failed.
caveat: Automatic updates depend on the engine's thresholds and settings, including asynchronous updates and per-statistic NORECOMPUTE; this scan does not establish when every statistic will refresh."#,
    ),
    (
        "manual-hot",
        r#"stale-stats:shop.customers · Medium · Medium · OptionalImprovement · score 24.25
title: Statistics on customers are stale: 150K changes since they were updated (75% of the table's rows)
summary: 150K changes to shop.customers (200K rows) since its statistics were last updated (2026-10-01). The optimizer uses these statistics for row estimates. Check current estimates against actual rows before choosing maintenance; modification counts alone do not measure query harm. Heavy queries in this workload read this table.
impact: 150K changes
metric: Changes since update
metric: Rows in table
metric: Statistics: st_customers
fix: Update the statistics now; if this table changes fast, schedule the update in a maintenance job.
sql: UPDATE STATISTICS [shop].[customers];
cost: Reads a sample of the table; run it outside peak hours on very large tables.
verify: After maintenance and representative workload, compare the changes-since-update counter on customers and fresh plan estimates with actual rows; check measured query time as well."#,
    ),
    (
        "manual",
        r#"stale-stats:shop.ticket_events · Low · Medium · OptionalImprovement · score 9.12
title: Statistics on ticket_events are stale: 300K changes since they were updated (38% of the table's rows)
summary: 300K changes to shop.ticket_events (800K rows) since its statistics were last updated (2026-10-01). The optimizer uses these statistics for row estimates. Check current estimates against actual rows before choosing maintenance; modification counts alone do not measure query harm.
impact: 300K changes
metric: Changes since update
metric: Rows in table
metric: Statistics: st_events
fix: Update the statistics now; if this table changes fast, schedule the update in a maintenance job.
sql: UPDATE STATISTICS [shop].[ticket_events];
cost: Reads a sample of the table; run it outside peak hours on very large tables.
verify: After maintenance and representative workload, compare the changes-since-update counter on ticket_events and fresh plan estimates with actual rows; check measured query time as well."#,
    ),
    (
        "postgres",
        r#"stale-stats:public.orders · Medium · Medium · OptionalImprovement · score 24.25
title: Statistics on orders are stale: 1.5M changes since they were updated (75% of the table's rows)
summary: 1.5M changes to public.orders (2.0M rows) since its statistics were last updated (2026-10-01). The optimizer uses these statistics for row estimates. Check current estimates against actual rows before choosing maintenance; modification counts alone do not measure query harm. Heavy queries in this workload read this table.
impact: 1.5M changes
metric: Changes since update
metric: Rows in table
fix: Analyze the table now. If autovacuum falls behind on it regularly, lower its analyze threshold for this table only.
sql: ANALYZE public.orders;
ALTER TABLE public.orders SET (autovacuum_analyze_scale_factor = 0.02);
cost: ANALYZE reads a sample of the table and does not block reads or writes.
verify: After maintenance and representative workload, compare the changes-since-update counter on orders and fresh plan estimates with actual rows; check measured query time as well.
--
stale-stats:public.customers · Low · Medium · OptionalImprovement · score 9.50
title: Statistics on customers are stale: 100K changes since they were updated (50% of the table's rows)
summary: 100K changes to public.customers (200K rows) since its statistics were last updated. The optimizer uses these statistics for row estimates. Check current estimates against actual rows before choosing maintenance; modification counts alone do not measure query harm.
impact: 100K changes
metric: Changes since update
metric: Rows in table
fix: Analyze the table now. If autovacuum falls behind on it regularly, lower its analyze threshold for this table only.
sql: ANALYZE public.customers;
ALTER TABLE public.customers SET (autovacuum_analyze_scale_factor = 0.02);
cost: ANALYZE reads a sample of the table and does not block reads or writes.
verify: After maintenance and representative workload, compare the changes-since-update counter on customers and fresh plan estimates with actual rows; check measured query time as well."#,
    ),
];
