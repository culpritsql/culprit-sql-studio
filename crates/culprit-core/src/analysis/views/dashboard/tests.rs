use super::{Capability, DashboardSignalSlot, Severity, dashboard_in, finding_evidence, in_sentence, t, trend};
use crate::Report;
use culprit_checks::views::dashboard::family_in;
use culprit_model::reports::dashboard::{Tile, TileKey, TileStatus};

#[test]
fn live_tile_orders_equal_timers_stably_and_keeps_counts_for_hidden_sessions() {
    let owner = culprit_portable_roster::engine_ids::POSTGRES;
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&owner)).unwrap();
    let profile = roster.require(&owner).unwrap().spec();
    let mut live: crate::LiveState = serde_json::from_value(serde_json::json!({
        "taken_at": "2026-10-11T12:00:00Z", "notes": [], "waits": [], "session_actions": [],
        "session_actions_note": null, "blocking": null,
        "sessions": [
            {"id": "1", "state": "active", "elapsed_ms": 2000},
            {"id": "2", "state": "active", "elapsed_ms": 2000},
            {"id": "3", "state": "active", "elapsed_ms": 2000},
            {"id": "4", "state": "active", "elapsed_ms": 3000},
            {"id": "5", "state": "idle in transaction", "transaction_ms": 600000},
            {"id": "6", "state": "active", "blocked_by": "1", "wait_ms": 31000},
            {"id": "7", "state": "active", "waiting_on_lock": true}
        ]
    }))
    .unwrap();
    live.blocking = crate::blocking::analyze_in(profile, &live.sessions, &[], &[]);
    let tile = super::now(profile, &live);
    assert_eq!(tile.status, TileStatus::Bad);
    assert_eq!(tile.items.iter().map(|item| item.id.as_str()).collect::<Vec<_>>(), ["1", "4", "2", "3"]);
    assert_eq!(tile.metric("active").unwrap().value, Some(6.0));
    assert_eq!(tile.metric("long-idle-in-transaction").unwrap().value, Some(1.0));
    assert_eq!(tile.metric("blocked").unwrap().value, None, "the native wait has no named blocker");
}

#[test]
fn a_blocked_chain_has_the_same_status_on_the_tile_as_in_live() {
    let owner = culprit_portable_roster::engine_ids::POSTGRES;
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&owner)).unwrap();
    let profile = roster.require(&owner).unwrap().spec();
    for (wait_ms, status) in [(900, TileStatus::Info), (2_000, TileStatus::Watch), (45_000, TileStatus::Bad)] {
        let mut live: crate::LiveState = serde_json::from_value(serde_json::json!({
            "taken_at": "2026-10-11T12:00:00Z", "notes": [], "waits": [], "session_actions": [],
            "session_actions_note": null, "blocking": null,
            "sessions": [{"id": "1", "state": "active"}, {"id": "2", "state": "active", "blocked_by": "1", "wait_ms": wait_ms}]
        }))
        .unwrap();
        live.blocking = crate::blocking::analyze_in(profile, &live.sessions, &[], &[]);
        assert_eq!(live.blocking.as_ref().unwrap().chains[0].status, status);
        let tile = super::now(profile, &live);
        assert_eq!((tile.status, tile.items[0].status), (status, Some(status)), "{wait_ms} ms");
        assert_eq!(tile.metric("blocked").unwrap().value, Some(1.0), "{wait_ms} ms");
    }
}

#[test]
fn deadlock_groups_keep_their_identity_and_order_when_labels_change_language() {
    use culprit_model::deadlock::{Deadlock, DeadlockPattern, DeadlockReport};
    use culprit_model::i18n;
    let mut report = {
        let snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    report.snapshot.deadlocks = Some(DeadlockReport {
        scope: Some(culprit_model::MeasurementScope::Database),
        source: "system_health".into(),
        since_hours: 24.0,
        deadlocks: [
            DeadlockPattern::Cycle,
            DeadlockPattern::Parallelism,
            DeadlockPattern::OppositeOrder,
            DeadlockPattern::LockEscalation,
            DeadlockPattern::KeyLookup,
            DeadlockPattern::LockConversion,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, pattern)| {
            let mut deadlock = Deadlock::new("system_health", Some(report.snapshot.taken_at.clone()), vec![], vec![]);
            deadlock.id = format!("event-{index}");
            deadlock.pattern = pattern;
            deadlock.objects = vec!["dbo.items".into()];
            deadlock
        })
        .collect(),
        ..Default::default()
    });
    let id = &report.snapshot.server.engine;
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(id)).unwrap();
    let source = crate::ResolvedReport::resolve(&report, &roster).unwrap();
    let render = || dashboard_in(&source).tile(TileKey::Deadlocks).unwrap().clone();
    let english = i18n::scope("en", render);
    let ids = |tile: &Tile| tile.items.iter().map(|item| item.id.clone()).collect::<Vec<_>>();
    assert_eq!(english.items.len(), 3);
    for language in ["de", "fr", "es"] {
        let translated = i18n::scope(language, render);
        assert_eq!(ids(&translated), ids(&english), "{language}");
        assert_ne!(translated.items[0].label, english.items[0].label);
    }
}

#[test]
fn capability_actions_are_facts_and_their_sentences_stay_intact() {
    use culprit_model::Capability;
    use culprit_model::MissingCapability;
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.workload = None;
    snapshot.server.missing = vec![MissingCapability::sql(
        Capability::IntervalHistory,
        "La collecte n’est pas disponible.".into(),
        culprit_model::AdviceSql::from_fragment(culprit_mssql_portable::advice_fragments::ENABLE_CURRENT_QUERY_STORE),
    )];
    snapshot.server.missing[0].fix = Some(culprit_model::LocalizedText::engine(
        "Instructions mention CREATE TABLE example; without authorizing it.",
    ));
    let report = {
        let snapshot = snapshot.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let dashboard = {
        let report: &crate::Report = &report;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        crate::analysis::dashboard_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
    };
    let tile = dashboard.tile(TileKey::Statistics).unwrap();
    assert_eq!(
        crate::test_support::granted_suggested(
            crate::test_support::engine(&culprit_portable_roster::builtin_roster(), &snapshot.server.engine).spec(),
            tile.fix_sql.as_ref()
        )
        .as_deref(),
        Some("ALTER DATABASE CURRENT SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE);")
    );
    assert!(tile.takeaway.ends_with("La collecte n’est pas disponible."));
    assert_eq!(report.summary.no_workload_capability, Some(Capability::IntervalHistory));
    snapshot.server.missing[0].action = None;
    assert!(
        {
            let report: &crate::Report = &{
                let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            };
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::dashboard_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
        }
        .tile(TileKey::Statistics)
        .unwrap()
        .fix_sql
        .is_none()
    );
}

#[test]
fn a_bucket_holding_a_lower_bound_is_left_out_of_the_comparison() {
    // Eight hours at a steady second an hour, except a bucket that holds only a lower bound (a running total fell
    // without a reset). Counted as 50 ms it would make the earlier hours look quieter and today look busier.
    let mut w = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES)
        .workload
        .expect("workload");
    let at = |h: usize| format!("2026-10-12T{h:02}:00:00Z");
    w.window_start = Some(at(0));
    let mut time_ms = vec![Some(1_000.0); 8];
    time_ms[2] = Some(50.0);
    w.timeline = Some(culprit_model::workload::Timeline {
        source: Default::default(),
        starts: (0..8).map(at).collect(),
        end: at(8),
        time_ms,
        executions: vec![Some(0.0); 8],
        unknown: Some((0..8).map(|i| i == 2).collect()),
    });
    let t = trend(&w).expect("a trend");
    assert!((t.ratio - 1.0).abs() < 1e-9, "{}", t.ratio);
}

#[test]
fn the_summary_and_dashboard_count_each_statement_once_in_the_first_three_actions() {
    use crate::analysis::support::{finding, subject};
    use culprit_model::finding::{Category, QueryRef, SubjectKind};

    let snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let engine = culprit_model::engine_access::EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
    let workload = snapshot.workload.as_ref().unwrap();
    let on = |name: &str, position: usize| {
        let mut item = finding("heavy-query", name, Category::Queries, subject(SubjectKind::Query, name));
        item.queries.push(QueryRef { id: workload.queries[position].id.clone(), plan_node: None, note: None });
        item
    };
    let mut context = on("context", 2);
    context.informational();
    let mut inactive = on("inactive", 2);
    inactive.inactive = true;
    let findings = [context, on("first", 0), inactive, on("same", 0), on("second", 1), on("outside", 2)];
    let summary = crate::analysis::summarize_in(&snapshot, &findings, engine);
    let expected = workload.statement_share(&workload.queries[0]) + workload.statement_share(&workload.queries[1]);
    assert!(expected > 0.05 && expected < 1.0);
    assert_eq!(summary.opportunities, 4);
    assert_eq!(summary.top_share, Some(expected));

    let tile = culprit_checks::views::dashboard::findings::findings(
        Some(workload),
        findings.iter().map(|finding| &finding.base),
    );
    assert!(tile.takeaway.contains(&culprit_model::format::percent(expected)));
    assert_eq!(tile.metric("context").unwrap().value, Some(1.0));
    assert_eq!(tile.metric("stopped").unwrap().value, Some(1.0));
    assert_eq!(
        tile.items.iter().map(|item| item.id.as_str()).collect::<Vec<_>>(),
        [findings[1].id.as_str(), findings[3].id.as_str(), findings[4].id.as_str()]
    );
}

#[test]
fn summary_and_dashboard_limit_old_cached_entries_to_their_share_per_hour() {
    use crate::analysis::support::{finding, subject};
    use culprit_model::finding::{Category, QueryRef, SubjectKind};

    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let engine = culprit_model::engine_access::EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
    let workload = snapshot.workload.as_mut().unwrap();
    workload.kind = Some(culprit_model::WorkloadKind::PlanCache);
    workload.windowed = false;
    workload.window_start = Some("2026-10-10T00:00:00Z".into());
    workload.window_end = Some("2026-10-13T08:00:00Z".into());
    workload.window_hours = Some(80.0);
    workload.timeline = None;
    workload.queries.truncate(2);
    workload.query_count = 2.0;
    workload.queries[0].first_seen = workload.window_start.clone();
    workload.queries[1].first_seen = Some("2026-10-12T22:00:00Z".into());
    // Equal totals from an 80-hour entry and a 10-hour entry, yielding 250 and 2,000 ms an hour.
    for query in &mut workload.queries {
        query.total_time_ms = 20_000.0;
    }
    workload.total_time_ms = 40_000.0;
    workload.hourly_time_ms = Some(2_250.0);

    let mut action = finding("heavy-query", "old", Category::Queries, subject(SubjectKind::Query, "old"));
    action.queries.push(QueryRef { id: workload.queries[0].id.clone(), plan_node: None, note: None });
    let expected = 250.0 / 2_250.0;
    assert_eq!(workload.statement_share(&workload.queries[0]), expected);
    let tile = culprit_checks::views::dashboard::findings::findings(Some(workload), [&action.base]);
    let summary = crate::analysis::summarize_in(&snapshot, &[action], engine);
    assert_eq!(summary.top_share, Some(expected));
    let share = culprit_model::format::percent(expected);
    assert!(tile.takeaway.contains(&share));
    assert!(summary.headline.contains(&share));
}

#[test]
fn the_first_of_equally_severe_findings_leads() {
    use culprit_model::finding::{Category, SubjectKind};
    let mut report = {
        let snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let make = |key: &str| {
        let mut f = crate::analysis::support::finding(
            "failing-query",
            key,
            Category::Queries,
            crate::analysis::support::subject(SubjectKind::Query, key),
        );
        f.severity = Severity::High;
        f.title = format!("{key} fails");
        f
    };
    report.findings.retain(|f| f.check != "failing-query");
    report.findings.extend([make("first"), make("second")]);
    assert_eq!(
        finding_evidence(&report.findings).headline(DashboardSignalSlot::FailingQuery),
        Some((Severity::High, culprit_model::i18n::LocalizedText::engine("first fails")))
    );
}

// Each kind of waiting as the waits tile names it mid-sentence ("Most time goes to disk reads (40%)"), word for word.
#[test]
fn wait_categories_read_mid_sentence() {
    use culprit_model::waits::WaitClass;
    let classes = [
        WaitClass::Rpc,
        WaitClass::Storage,
        WaitClass::Cpu,
        WaitClass::Io,
        WaitClass::Rows,
        WaitClass::Lock,
        WaitClass::Latch,
        WaitClass::Log,
        WaitClass::Network,
        WaitClass::Parallelism,
        WaitClass::Memory,
        WaitClass::Compilation,
        WaitClass::Other,
    ];
    let said: Vec<String> = classes.into_iter().map(in_sentence).collect();
    assert_eq!(
        said,
        [
            "distributed RPCs",
            "storage I/O",
            "CPU",
            "disk reads",
            "row access",
            "locks",
            "in-memory contention",
            "log writes",
            "sending results",
            "parallel queries",
            "memory",
            "compiling plans",
            "everything else",
        ]
    );
}

#[test]
fn admitted_dashboard_and_digest_match_saved_entry_output() {
    let report = {
        let snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let source = crate::ResolvedReport::resolve(&report, &roster).unwrap();
    let admitted = dashboard_in(&source);
    assert_eq!(
        culprit_model::plan::digest(&serde_json::to_vec(&admitted).unwrap()),
        "c2ff1655efb9f8348393e7bd265352bb873b7a7338e466b6adf6c23e7d87b09a"
    );
    let admitted = crate::analysis::digest_in(&source, None, 5, 5).unwrap();
    assert_eq!(
        culprit_model::plan::digest(&serde_json::to_vec(&admitted).unwrap()),
        "d704a2383726d256342afef645d62e19923734a307b6e4a217fdd8e5842bd73c"
    );
    // Rendering the typed index advice must reproduce the original public digest byte for byte.
    let target = culprit_model::AdvicePresentation::granted_for(owner);
    let presented = culprit_model::present_json_string(&admitted, target).unwrap();
    assert_eq!(
        culprit_model::plan::digest(presented.as_bytes()),
        "830713d5213c229efa5685e8263cda385f9aaf950edd048cfa8ad9548bddfd80"
    );
}

#[test]
fn foreign_source_names_alone_cannot_replace_the_admitted_engines_dashboard_tiles() {
    use culprit_model::{Coverage, SourceState};
    use culprit_yugabyte_knowledge::DocdbRead;

    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let mut snapshot = crate::analysis::waits::snapshot_with(owner.id().clone());
    snapshot.pressure = None;
    let mut report = crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
    let tiles = |report: &Report| {
        let admitted = crate::ResolvedReport::resolve(report, &roster).unwrap();
        dashboard_in(&admitted)
            .tiles
            .into_iter()
            .filter(|tile| matches!(tile.key, TileKey::Health | TileKey::Failures))
            .collect::<Vec<_>>()
    };
    let baseline = tiles(&report);
    assert_eq!(baseline.len(), 2);
    let mut foreign = Coverage::default();
    for read in [DocdbRead::NodeResources, DocdbRead::Terminations] {
        foreign.recorded(&read.source(), SourceState::Unavailable, None);
    }
    let gaps = foreign.outcomes();
    assert_eq!(gaps.len(), 2);
    report.snapshot.sources.extend(gaps);
    assert_eq!(tiles(&report), baseline);
}

#[test]
fn admitted_clickhouse_dashboard_distinguishes_empty_replication_from_unreadable() {
    let snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/clickhouse-demo.json")).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
    let engine = roster.require(&culprit_portable_roster::engine_ids::CLICKHOUSE).unwrap();
    let mut report = crate::analysis::analyze_admitted(snapshot, &[], &roster, engine).unwrap();
    let dashboard = dashboard_in(&crate::ResolvedReport::resolve(&report, &roster).unwrap());
    let replication = dashboard.tiles.iter().find(|tile| tile.key == TileKey::Replication).unwrap();
    assert_eq!(replication.status, TileStatus::Info);
    assert_eq!(replication.takeaway, t!("provider.clickhouse.replication.empty"));

    report.snapshot.sources.iter_mut().find(|source| source.source == "system.replicas").unwrap().state =
        culprit_model::coverage::SourceState::Unavailable;
    let dashboard = dashboard_in(&crate::ResolvedReport::resolve(&report, &roster).unwrap());
    let replication = dashboard.tiles.iter().find(|tile| tile.key == TileKey::Replication).unwrap();
    assert_eq!(replication.status, TileStatus::Unavailable);
    assert_eq!(
        replication.takeaway,
        t!("view.dashboard.replication.unreadable", family = family_in(&report.snapshot.server, engine.spec()))
    );
}

#[test]
fn storage_and_waits_only_call_out_a_known_disabled_server_timer() {
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let mut snapshot = crate::analysis::waits::snapshot_with(engine.id().clone());
    snapshot.waits.clear();
    snapshot.pressure = None;
    let mut report = crate::analysis::analyze_admitted(snapshot, &[], &roster, engine).unwrap();
    let check = |report: &Report, disabled: bool| {
        let source = crate::ResolvedReport::resolve(report, &roster).unwrap();
        assert!(source.snapshot().waits().is_none());
        let dashboard = dashboard_in(&source);
        let tile = |key| dashboard.tiles.iter().find(|tile| tile.key == key).unwrap();
        assert_eq!(tile(TileKey::Waits).fix_sql.is_some(), disabled);
        assert_eq!(tile(TileKey::Storage).takeaway == t!("view.dashboard.storage.postgres_untimed"), disabled);
    };
    let position = report.snapshot.settings.iter().position(|row| row.name == "track_io_timing").unwrap();
    report.snapshot.settings[position].value = "off".into();
    check(&report, true);
    report.snapshot.settings[position].scope = "session".into();
    check(&report, false);
    report.snapshot.settings[position].scope = "server".into();
    let mut overriding = report.snapshot.settings[position].clone();
    overriding.name = "TRACK_IO_TIMING".into();
    overriding.value = "on".into();
    report.snapshot.settings.push(overriding);
    check(&report, false);
    report.snapshot.settings.reverse();
    check(&report, false);
}

#[test]
fn query_store_capacity_warning_requires_the_settings_owner() {
    use culprit_model::catalog::Setting;
    use culprit_mssql::query_store::settings::{CLEANUP_MODE, MAX_SIZE_MB, SIZE_MB};
    use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};

    let warning = t!("view.dashboard.statistics.query_store_full", share = culprit_model::format::percent(0.9));
    for (id, warns) in [(MSSQL, true), (POSTGRES, false)] {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap();
        let owner = roster.require(&id).unwrap();
        let snapshot = crate::analysis::waits::snapshot_with(id);
        let mut report = crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
        report.findings.clear();
        // The dashboard has storage evidence alone. A configuration finding also requires an operation mode.
        report.snapshot.settings = [(SIZE_MB, "90"), (MAX_SIZE_MB, "100"), (CLEANUP_MODE, "OFF")]
            .into_iter()
            .map(|(name, value)| Setting {
                name: name.into(),
                value: value.into(),
                default_value: None,
                scope: "database".into(),
            })
            .collect();
        let dashboard = dashboard_in(&crate::ResolvedReport::resolve(&report, &roster).unwrap());
        let statistics = dashboard.tiles.iter().find(|tile| tile.key == TileKey::Statistics).unwrap();
        assert_eq!(statistics.takeaway == warning, warns, "{}", report.snapshot.server.product);
    }
}

#[test]
fn missing_terminal_history_uses_the_admitted_owners_label_and_stays_visible() {
    let owner_id = culprit_portable_roster::engine_ids::CLICKHOUSE;
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&owner_id)).unwrap();
    let owner = roster.require(&owner_id).unwrap();
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/clickhouse-demo.json")).unwrap();
    snapshot.workload = None;
    snapshot.server.missing =
        vec![culprit_model::MissingCapability::new(Capability::TerminalQueryLog, "History is unavailable.".into())];
    let mut report = crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
    let dashboard = dashboard_in(&crate::ResolvedReport::resolve(&report, &roster).unwrap());
    let tile = dashboard.tile(TileKey::Statistics).unwrap();
    assert_eq!(tile.status, TileStatus::Bad);
    assert_eq!(tile.items.len(), 1);
    assert_eq!(tile.items[0].label, "ClickHouse query log");
    assert_eq!(report.summary.no_workload_capability, Some(Capability::TerminalQueryLog));

    report.snapshot.server.missing[0].capability = Capability::QueryLog;
    let dashboard = dashboard_in(&crate::ResolvedReport::resolve(&report, &roster).unwrap());
    let tile = dashboard.tile(TileKey::Statistics).unwrap();
    assert_eq!(tile.status, TileStatus::Unavailable);
    assert!(tile.items.is_empty());
}

#[test]
fn refused_plan_dashboard_tile_matches_missing_plan() {
    let mut r = {
        let snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let s = &mut r.snapshot;
    let queries = &mut s.workload.as_mut().unwrap().queries;
    let mut admitted = queries.iter().find(|q| q.plan.is_some()).unwrap().clone();
    admitted.last_seen = None;
    admitted.executions = admitted.executions.max(2.0);
    let mut excluded = admitted.clone();
    excluded.id = "excluded".into();
    let plan = excluded.plan.as_mut().unwrap();
    *plan = crate::analysis::plan_fixture::for_owner(plan, culprit_portable_roster::engine_ids::POSTGRES);
    *queries = vec![admitted, excluded];
    s.sources.retain(|s| s.source != culprit_model::coverage::sources::INDEXES);
    s.sources.push(culprit_model::coverage::SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_model::coverage::sources::INDEXES)
            .expect("a valid source identifier"),
        state: culprit_model::coverage::SourceState::Unavailable,
        reason: Some(culprit_model::LocalizedText::engine("Catalog unavailable")),
    });
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    assert!(crate::ResolvedReport::resolve(&r, &roster).is_err());
    let all = culprit_portable_roster::builtin_roster();
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
    let queries = r.snapshot.queries();
    assert!(crate::analysis::support::check_query_plan(&queries[0], Some(plans)).is_some());
    assert!(crate::analysis::support::check_query_plan(&queries[1], Some(plans)).is_none());
    let tile = |r: &Report| {
        let admitted = crate::ResolvedReport::resolve(r, &all).unwrap();
        let d = super::dashboard_with_plans(&admitted, plans);
        let plans = d.tiles.iter().find(|tile| tile.key == TileKey::Plans).unwrap();
        let stats = d.tile(TileKey::Statistics).unwrap();
        assert_eq!(stats.metric("plans").unwrap().value, Some(1.0));
        serde_json::to_value(plans).unwrap()
    };
    let refused = tile(&r);
    r.snapshot.workload.as_mut().unwrap().queries[1].plan = None;
    let absent = tile(&r);
    assert_eq!(absent["metrics"][0]["value"], 1.0);
    assert_eq!(refused, absent);

    // One run is historical. The plan is still captured even though no current advice may cite it.
    r.snapshot.workload.as_mut().unwrap().queries[0].executions = 1.0;
    let historical = tile(&r);
    assert_eq!(historical["metrics"][0]["value"], 0.0);
    assert_eq!(historical["metrics"][1]["value"], 1.0);
}
