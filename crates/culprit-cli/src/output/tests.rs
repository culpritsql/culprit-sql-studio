use super::*;
use culprit_model::presentation::section::Section;
use culprit_model::{
    Environment,
    error::{Error, FailureClass, HttpFailure, StorageCode},
    i18n::ReportText,
    t,
};
use culprit_workspace::reports::fixtures::ReportFixture;

use crate::test_support::{disclosure_probe, disclosure_scan, disclosure_snapshot};

#[test]
fn marked_scan_json_publishes_only_redacted_reports_from_every_engine() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in disclosure_snapshot::engines() {
        let snapshot = disclosure_snapshot::marked_snapshot(&engine);
        let owner = roster.require(&engine).unwrap();
        let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
        let admitted = culprit_workspace::resolve_report(&report, &roster).unwrap();
        let disclosed = disclosure::report(&admitted).unwrap();
        let advice = culprit_workspace::index_advice_in(&admitted);
        let published_advice = views::index_advice_json(&advice, &admitted).unwrap();
        assert_eq!(published_advice["engine"], engine.as_str());
        assert_eq!(disclosure_probe::violation(&published_advice.to_string()), None, "{}", engine.as_str());
        for path in [None, Some(Path::new("fixture.json"))] {
            let published = published_report_json(&admitted, &disclosed, path).unwrap();
            assert_eq!(published.get("report_path").is_some(), path.is_some());
            assert_eq!(disclosure_probe::violation(&published.to_string()), None, "{}", engine.as_str());
        }
    }
}

#[tokio::test]
async fn provisioned_scan_and_verify_publish_the_real_file_query_log_without_literals() {
    use culprit_workspace::{Workspace, secrets::Memory};
    use std::sync::Arc;
    let root = tempfile::tempdir().unwrap();
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let workspace = Workspace::create_in(root.path().join("workspace"), roster, Arc::new(Memory::default())).unwrap();
    disclosure_scan::install_scan(&workspace, root.path());
    let owner = workspace.begin_provider_read(culprit_protocol::provider_observation::ProviderReadKind::Scan).unwrap();
    let result = workspace
        .scan("local", &culprit_model::snapshot_options::SnapshotOptions::default(), owner.operation().unwrap())
        .await;
    let report = owner.finish_call(result).into_result().unwrap();
    let admitted = culprit_workspace::resolve_report(&report, workspace.roster()).unwrap();
    let disclosed = disclosure::report(&admitted).unwrap();
    let published = published_report_json(&admitted, &disclosed, None).unwrap();
    let queries = published["snapshot"]["workload"]["queries"].as_array().unwrap();
    assert_eq!(queries.len(), 1);
    assert_eq!(disclosure_probe::violation(&published.to_string()), None);
    let args = crate::share_cmd::VerifyArgs { connection: "local".into(), ids: vec![], no_redact: false };
    let body = crate::share_cmd::verification_for_output(&workspace, &args, Format::Json).await.unwrap();
    for finding in &body.findings {
        assert_ne!(finding.id, "[unknown]");
        assert!(disclosed.findings.iter().any(|published| published.id == finding.id.as_str()));
    }
    assert_eq!(disclosure_probe::violation(&serde_json::to_string(&body).unwrap()), None);

    let unknown = "missing-index:private-db.orders(secret)";
    let mut args = crate::share_cmd::VerifyArgs { ids: vec![unknown.to_owned()], ..args };
    let hidden = crate::share_cmd::verification_for_output(&workspace, &args, Format::Sarif).await.unwrap();
    assert_eq!(hidden.findings[0].id, "[unknown]");
    assert!(!serde_json::to_string(&hidden).unwrap().contains(unknown));
    args.no_redact = true;
    let original = crate::share_cmd::verification_for_output(&workspace, &args, Format::Json).await.unwrap();
    assert_eq!(original.findings[0].id, unknown);
}

fn report() -> Report {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json"))
        .expect("fixture");
    serde_json::from_str(&text).expect("report")
}

#[test]
fn scan_and_top_share_the_measured_day_boundary() {
    use std::io::{Read, Seek};
    let roster = culprit_portable_roster::builtin_roster();
    let mut report = report();
    for (hours, daily) in [(None, false), (Some(19.0 + 59.0 / 60.0), false), (Some(20.0), true)] {
        report.snapshot.workload.as_mut().unwrap().window_hours = hours;
        let mut file = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Text, Some(file.try_clone().unwrap()));
        out.scan_text(&report, false, Path::new("fixture.json"));
        let admitted = culprit_workspace::resolve_report(&report, &roster).unwrap();
        out.top_in(&admitted, QueryOrder::Time, 1).unwrap();
        out.flush().unwrap();
        file.rewind().unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        assert_eq!(text.lines().nth(1).unwrap().contains("database time per day"), daily);
        assert_eq!(text.contains("share of DB time · runs/day"), daily);
    }
}

fn saved_workspace(home: &Path) -> culprit_workspace::Workspace {
    use culprit_workspace::{NewConnection, Workspace, secrets::Memory};
    use std::sync::Arc;
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let ws = Workspace::create_in(home.join("workspace"), roster, Arc::new(Memory::default())).unwrap();
    for name in ["primary", "staging"] {
        ws.connections()
            .add(NewConnection {
                name: name.into(),
                input: format!("mssql://reader@{name}.invalid/culprit_demo").into(),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
    }
    ws
}

fn progress_lines(progress: &culprit_core::QueryProgress) -> Vec<String> {
    let roster = culprit_portable_roster::builtin_roster();
    lines(|out| out.query_progress(progress, false, &roster).unwrap())
}

fn lines(print: impl FnOnce(&Out)) -> Vec<String> {
    use std::io::{Read, Seek};
    let mut file = tempfile::tempfile().unwrap();
    let out = Out::plain(Format::Text, Some(file.try_clone().unwrap()));
    print(&out);
    out.flush().unwrap();
    file.rewind().unwrap();
    let mut text = String::new();
    file.read_to_string(&mut text).unwrap();
    text.lines().map(str::to_owned).collect()
}

#[test]
fn indexes_that_the_scan_could_not_read_are_no_all_clear() {
    let mut report = report();
    report.snapshot.indexes.clear();
    let indexes = report.snapshot.sources.iter_mut().find(|source| source.source == "indexes").unwrap();
    indexes.state = culprit_model::SourceState::Unavailable;
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = culprit_workspace::resolve_report(&report, &roster).unwrap();
    let said = lines(|out| out.index_advice(&admitted).unwrap()).join("\n");
    assert!(said.contains("No index changes can be chosen safely from this scan."), "{said}");
    assert!(!said.contains(&t!("cli.indexes.nothing")), "{said}");
}

#[test]
fn live_counts_a_session_with_two_waiting_requests_once() {
    let session = |id: &str, blocked_by: Option<&str>| serde_json::json!({ "id": id, "state": "running", "blocked_by": blocked_by, "wait_ms": 2_000.0 });
    let mut live: culprit_core::LiveState = serde_json::from_value(serde_json::json!({
        "taken_at": "2026-01-01T12:00:00Z", "session_actions": [], "waits": [], "notes": [],
        "sessions": [session("51", None), session("52", Some("51")), session("52", Some("51"))],
    }))
    .unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().spec();
    live.blocking = culprit_core::blocking::analyze_in(engine, &live.sessions, &[], &[]);
    let said = lines(|out| out.live(&live));
    assert_eq!(said.len(), 4, "{said:?}");
    assert_eq!(said[0], format!("! {}", t!("cli.live.blocked", n = 1, count = "1")));
    assert!(said[2].contains(" blocked by 51") && !said[2].contains("likely"), "{said:?}");
    live.sessions[1].blocking_status = Some(culprit_protocol::ActivityBlockingStatus::OnlyCandidate);
    assert!(lines(|out| out.live(&live))[2].contains(" likely blocked by 51"));
}

#[test]
fn live_says_that_a_batch_is_not_the_current_statement_and_why_there_is_no_sql() {
    use culprit_model::{
        NativeIdentity,
        plan::{DefinitionPayload, PayloadUnavailable},
    };
    use culprit_protocol::activity::{CodeContent, CodeIdentity, CodePhase, RequestCode};

    let session = |id: &str, sql: Option<&str>| serde_json::json!({ "id": id, "state": "running", "sql": sql });
    let mut live: culprit_core::LiveState = serde_json::from_value(serde_json::json!({
        "taken_at": "2026-01-01T12:00:00Z", "session_actions": [], "waits": [], "notes": [],
        "sessions": [session("51", None), session("52", None), session("53", None), session("54", Some("SELECT 4")), session("55", None), session("56", Some("SELECT 6"))],
    }))
    .unwrap();
    let batch = CodeContent::Batch { text: DefinitionPayload::from_redacted_text("SELECT 1;\n SELECT 2".into()) };
    let module = CodeContent::module(NativeIdentity::new("7"), Some("dbo.close_day".into()), None);
    let unread = CodeContent::Batch { text: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized } };
    let around = RequestCode {
        identity: CodeIdentity::new(NativeIdentity::new("02AB")),
        content: module.clone(),
        phase: CodePhase::Running,
    };
    let code = [(batch, CodePhase::Unknown), (module, CodePhase::Ended), (unread, CodePhase::Unknown)];
    for (session, (content, phase)) in live.sessions.iter_mut().zip(code) {
        let identity = CodeIdentity::new(NativeIdentity::new("02AB"));
        session.code = Some(RequestCode { identity, content, phase });
    }
    live.sessions[2].sql_unavailable = Some(PayloadUnavailable::Oversized);
    live.sessions[4].sql_unavailable = Some(PayloadUnavailable::Restricted);
    live.sessions[5].code = Some(around);
    let said = lines(|out| out.live(&live)).join("\n");
    let shown = [
        "The current statement isn't known. Any SQL shown for the request is its whole batch. · SELECT 1; SELECT 2",
        "The last statement of this request had ended, but the request itself hadn't. The request was in dbo.close_day.",
        "The current statement isn't known. SQL was unavailable because it exceeded the capture limit.",
        "SELECT 4",
        "SQL was unavailable because access was restricted.",
        "The request was in dbo.close_day. · SELECT 6",
    ];
    for line in shown {
        assert!(said.lines().any(|shown| shown.ends_with(&format!("  {line}"))), "{said}");
    }
}

#[test]
fn a_running_statement_reads_from_its_totals_down_to_its_steps() {
    use culprit_model::actual::{NodeProgress, NodeState};

    let report = report();
    let plans = report.snapshot.queries().iter().filter_map(|query| query.plan.as_ref());
    let plan = plans.max_by_key(|plan| plan.nodes().len()).unwrap().clone();
    let steps: Vec<_> = plan.nodes().iter().map(|node| (node.id, node.op.clone())).collect();
    assert!(steps.len() > 2);
    let step = |index: usize, state, rows, fraction, over_estimate| NodeProgress {
        node_id: steps[index].0,
        state,
        rows: Some(rows),
        est_rows: Some(100.0),
        elapsed_ms: None,
        cpu_ms: None,
        logical_reads: None,
        fraction,
        over_estimate,
    };
    let mut progress =
        culprit_core::QueryProgress::unobserved("42", report.snapshot.server.engine.clone(), "2020-01-01".into());
    assert_eq!(progress_lines(&progress), ["No current request could be established for session 42."]);
    progress.note = Some("Counters come from the engine.".into());
    progress.running = Some(false);
    assert_eq!(
        progress_lines(&progress),
        ["Session 42 isn't running a statement right now.", "Counters come from the engine."]
    );

    progress.running = Some(true);
    progress.elapsed_ms = Some(2_000.0);
    progress.logical_reads = Some(1.0);
    progress.wait = Some("PAGEIOLATCH_SH".into());
    progress.phase = Some("Sorting".into());
    progress.phase_fraction = Some(0.25);
    let basis = "Reported by the engine".to_owned();
    progress.estimate = Some(culprit_protocol::query_progress::StatementEstimate::Command { fraction: 0.5, basis });
    progress.hot_node = Some(steps[1].0);
    progress.nodes =
        vec![step(0, NodeState::Running, 50.0, Some(0.5), None), step(1, NodeState::Done, 300.0, Some(1.0), Some(3.0))];
    progress.plan = Some(plan);
    let lines = progress_lines(&progress);
    assert_eq!(lines.len(), 5 + steps.len());
    assert_eq!(lines[0], "Session 42 · running 2.0 s · 1 read · waiting on PAGEIOLATCH_SH");
    assert_eq!(lines[1], "Sorting · 25%");
    assert_eq!(lines[2], format!("{}{} 50%  Reported by the engine", "█".repeat(12), "░".repeat(12)));
    assert!(lines[3].starts_with(&format!("Busiest step right now: {}", steps[1].1)), "{}", lines[3]);
    assert!(lines[4].starts_with(&format!("█████░░░░░  50%  {}", steps[0].1)), "{}", lines[4]);
    assert!(lines[4].ends_with("50 / 100 rows  running"), "{}", lines[4]);
    assert!(lines[5].starts_with(&format!("██████████ 100%    {}", steps[1].1)), "{}", lines[5]);
    assert!(lines[5].contains("300 / 100 rows") && lines[5].contains("the estimate)"), "{}", lines[5]);
    assert!(lines[6].contains(&steps[2].1) && lines[6].ends_with("est."), "{}", lines[6]);
    assert_eq!(lines.last().unwrap(), "Counters come from the engine.");

    progress.nodes =
        vec![step(0, NodeState::Running, 50.0, None, None), step(1, NodeState::Running, 0.0, Some(0.0), None)];
    let lines = progress_lines(&progress);
    assert!(lines[4].starts_with(&format!("░░░░░░░░░░    —  {}", steps[0].1)), "nobody knows how far: {}", lines[4]);
    assert!(lines[5].starts_with(&format!("░░░░░░░░░░   0%    {}", steps[1].1)), "measured: {}", lines[5]);
}

#[test]
fn an_operator_without_a_measured_time_has_no_share() {
    let samples: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../../../fixtures/plan-view.sample.json")).unwrap();
    let saved = samples.into_iter().find(|sample| sample["name"] == "batch-mode").unwrap()["plan"].take();
    let plan: culprit_portable_roster::BuiltinPlan = serde_json::from_value(saved).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&plan.engine).unwrap().plan_policy();
    let view = culprit_portable_roster::PlanView::open(&plan, owner).unwrap();
    let said = lines(|out| out.plan_in(view).unwrap());
    let step = |op: &str| said.iter().find(|line| line.contains(op)).unwrap();
    assert!(step("Compute Scalar").starts_with("   —  "), "SQL Server doesn't time it: {said:?}");
    assert!(step("Index Seek").contains('%'), "{said:?}");
}

/// Its joins ran in batch mode, where a step's time is its own. The steps took 208 ms, the lower join 66 of them.
#[test]
fn the_slowest_step_of_a_batch_mode_plan_is_the_one_that_took_longest() {
    let roster = culprit_portable_roster::builtin_roster();
    let file = include_str!("../../../culprit-workspace/tests/insights/mssql-parallel.sqlplan");
    let plan = culprit_workspace::plan_io::read(file, &roster).unwrap();
    let view = culprit_portable_roster::PlanView::resolve(&plan, &roster).unwrap();
    let said = lines(|out| out.plan_in(view).unwrap());
    let of = |step: &str| said.iter().filter(|line| line.contains(step)).map(|line| line.trim()).collect::<Vec<_>>();
    let joins = of("Hash Match");
    assert_eq!(joins.len(), 3, "both joins and the slowest step: {said:?}");
    assert!(joins[0].starts_with("19%") && joins[0].ends_with("rows 200K → 200K · 40 ms"), "{said:?}");
    assert!(joins[1].starts_with("32%") && joins[1].ends_with("rows 1.5M → 1.5M · 66 ms"), "{said:?}");
    assert_eq!(joins[2], "Most operator time: Hash Match · 66 ms (32% of timed operators)");
    assert!(of("Parallelism")[0].starts_with("<1%"), "{said:?}");
}

fn said(plan: &str, edit: &dyn Fn(&mut culprit_model::plan::PlanFacts)) -> String {
    let roster = culprit_portable_roster::builtin_roster();
    let mut plan = culprit_workspace::plan_io::read(plan, &roster).unwrap();
    edit(plan.facts_mut());
    let owner = roster.require(&plan.engine).unwrap().plan_policy();
    let view = culprit_portable_roster::PlanView::open(&plan, owner).unwrap();
    lines(|out| out.plan_in(view).unwrap()).join("\n")
}

#[test]
fn a_plan_that_ran_says_how_much_cpu_its_functions_used() {
    let timed = r#"{"Plan":{"Node Type":"Seq Scan","Total Cost":12.5,"Actual Rows":3,"Actual Loops":1,
        "Actual Total Time":950},"Execution Time":950}"#;
    let untimed = r#"{"Plan":{"Node Type":"Seq Scan","Total Cost":12.5,"Actual Rows":3,"Actual Loops":1}}"#;
    let facts = |udf: Option<f64>| {
        move |facts: &mut culprit_model::plan::PlanFacts| (facts.cpu_ms, facts.udf_cpu_ms) = (Some(900.0), udf)
    };
    assert!(said(timed, &facts(Some(500.0))).contains("900 ms CPU · 500 ms CPU in scalar functions"));
    assert!(said(untimed, &facts(Some(500.0))).contains(" · 500 ms CPU in scalar functions"));
    for none in [None, Some(0.0)] {
        assert!([timed, untimed].iter().all(|plan| !said(plan, &facts(none)).contains("scalar functions")), "{none:?}");
    }
}

#[test]
fn a_plan_says_which_indexes_it_assumes_and_which_triggers_ran() {
    let assumed = said(r#"{"Plan":{"Node Type":"Seq Scan","Total Cost":12.5}}"#, &|facts| {
        facts.virtual_indexes = vec!["orders_by_day".into()];
    });
    assert!(assumed.contains("orders_by_day"), "{assumed}");
    let ran = r#"{"Plan":{"Node Type":"Seq Scan","Total Cost":12.5,"Actual Rows":3,"Actual Loops":1},
        "Triggers":[{"Trigger Name":"orders_audit","Relation":"orders","Time":1.5,"Calls":3}]}"#;
    let ran = said(ran, &|_| {});
    assert!(ran.contains("orders_audit"), "{ran}");
}

/// SQL Server can keep the rows of a run that is still going or was stopped, beside the time of the one before it.
#[test]
fn a_kept_plan_says_when_the_last_completed_run_started_and_whose_rows_it_can_hold() {
    let untimed = r#"{"Plan":{"Node Type":"Seq Scan","Total Cost":12.5,"Actual Rows":3,"Actual Loops":1}}"#;
    let timed = r#"{"Plan":{"Node Type":"Seq Scan","Total Cost":12.5,"Actual Rows":3,"Actual Loops":1,
        "Actual Total Time":950},"Execution Time":950}"#;
    for plan in [untimed, timed] {
        let known = said(plan, &|facts| {
            facts.last_run_at = Some("2026-10-11T12:00:00Z".to_owned().try_into().unwrap());
        });
        let sentence = "The last completed run started 2026-10-11 12:00:00Z. \
                        The rows can come from a newer run that hasn't completed.";
        assert!(known.lines().any(|line| line == sentence), "{known}");
        assert!(!said(plan, &|_| {}).contains("completed run"), "a plan without the time says nothing about it");
    }
}

#[test]
fn cli_report_publication_refuses_excluded_builtins_and_nested_progress_plans() {
    use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};

    let report = report();
    let mssql = culprit_portable_roster::builtin_subset(&[MSSQL]).unwrap();
    let postgres = culprit_portable_roster::builtin_subset(&[POSTGRES]).unwrap();
    let drift = culprit_workspace::drift_reports_in(&report, &report, &mssql).unwrap();
    let source: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/changes.sample.json")).unwrap();
    let changes: culprit_core::Changes = serde_json::from_value(source["mssql-demo"].clone()).unwrap();
    let mut progress = culprit_core::QueryProgress::unobserved("1", POSTGRES, report.snapshot.taken_at.clone());
    progress.plan = Some(
        report
            .snapshot
            .workload
            .as_ref()
            .unwrap()
            .queries
            .iter()
            .find_map(|query| query.plan.clone())
            .expect("demo report has a plan"),
    );
    let full = culprit_portable_roster::builtin_roster();
    assert!(views::query_progress_json(&progress, false, &full).unwrap()["plan"].is_object());
    assert!(views::query_progress_json(&progress, true, &postgres).is_err());
    for format in [Format::Json, Format::Text] {
        let out = Out::plain(format, None);
        assert!(out.drift(&drift, &postgres).is_err());
        assert!(out.changes(&changes, &postgres).is_err());
        assert!(out.query_progress(&progress, false, &postgres).is_err());
    }
    let mut excluded_side = drift;
    excluded_side.b.engine = POSTGRES;
    assert!(disclosure::drift(&excluded_side, &mssql).is_err());
}

#[test]
fn cli_drift_names_both_databases_and_advice_links_to_the_findings_of_its_report() {
    let root = tempfile::tempdir().unwrap();
    let ws = saved_workspace(root.path());
    let fixture = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json"));
    let mut original = ws.reports().analyze_file(fixture).unwrap();
    let mut save = |name: &str| {
        original.snapshot.connection = name.to_owned();
        culprit_workspace::reports::save_for_connection(&ws, name, &original).unwrap();
        let source = ws.require_local_saved_report(name).unwrap();
        source.report().unwrap().unwrap()
    };
    let (left, right) = (save("primary"), save("staging"));
    let drift = culprit_workspace::drift_reports_in(&left, &right, ws.roster()).unwrap();
    let published = disclosure::drift(&drift, ws.roster()).unwrap();
    assert_eq!(published.a.database, left.snapshot.server.database);
    assert_eq!(published.b.database, right.snapshot.server.database);

    let selected = culprit_workspace::resolve_report(&left, ws.roster()).unwrap();
    let disclosed = disclosure::report(&selected).unwrap();
    let advice = culprit_workspace::index_advice_in(&selected);
    let projected = disclosure::index_advice(&advice, &selected).unwrap();
    let links = projected
        .candidates
        .iter()
        .filter_map(|row| row.finding_id.as_deref())
        .chain(projected.cleanups.iter().filter_map(|row| row.finding_id.as_deref()))
        .chain(projected.tables.iter().filter_map(|row| row.finding_id.as_deref()));
    assert!(links.clone().next().is_some());
    for public in links {
        assert!(disclosed.findings.iter().any(|finding| finding.id == public), "{public}");
    }
}

#[test]
fn shared_prepared_json_distinguishes_an_empty_native_population_from_no_section() {
    let mut report = report();
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&report.snapshot.server.engine).unwrap();
    let policy = culprit_model::disclosure::SqlDisclosure::redacted(engine);
    report.sections = Default::default();
    let mut missing = json!({});
    culprit_workspace::presentation::waits::wire::write_prepared(&mut missing, &report.sections, policy);
    assert!(missing.get("table_memory").is_none());

    report.put_native_fixture(culprit_core::NativeDetail::TableMemory(Vec::new()));
    let mut measured = json!({});
    culprit_workspace::presentation::waits::wire::write_prepared(&mut measured, &report.sections, policy);
    assert_eq!(measured["table_memory"], json!([]));
}

#[test]
fn stopped_findings_get_their_own_section_and_text_stays_text() {
    let mut r = report();
    let context = r.findings.iter().filter(|f| !f.is_actionable()).count();
    r.findings[0].inactive = true;
    r.findings[1].title = "orders <img src=x onerror=alert(1)> | split".into();
    let md = markdown_report(&r);
    assert!(md.contains(&format!("## Information and history ({})", context + 1)), "{md}");
    assert!(md.contains("&lt;img") && !md.contains("<img"));
    assert!(md.contains("\\| split"));
}

#[test]
fn compact_saved_scan_json_preserves_both_counter_populations_without_private_originals() {
    let mut report = report();
    let (source, records) = culprit_workspace::fixture_admission::recorded::performance_counter_evidence(
        culprit_workspace::fixture_admission::cases::PerformanceCounterCase::Exact,
    );
    let coverage = source
        .observation
        .snapshot()
        .unwrap()
        .sources
        .iter()
        .find(|coverage| coverage.source == culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id)
        .unwrap();
    let observations = records
        .iter()
        .filter_map(|record| {
            let culprit_core::telemetry::TelemetryRecord::Operational(row) = record else { panic!() };
            (row.source == coverage.source).then_some(row)
        })
        .collect::<Vec<_>>();
    let engine = culprit_model::engine_access::EngineAccess::admitted(
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
    );
    let shared =
        culprit_core::analysis::performance_counters::explain_source_in(&source, coverage, &observations, true, engine)
            .unwrap();
    let selected = culprit_core::analysis::performance_counters::explain_recorded(
        &culprit_core::telemetry::RecordedOperationalRead::Unavailable {
            reason: culprit_model::message!("view.performance_counters.invalid"),
        },
        engine,
    )
    .unwrap();
    report.put_native_fixture(culprit_core::NativeDetail::PerformanceCounters(vec![shared, selected]));
    let value = serde_json::to_value(report_json(&report, Some(Path::new("saved-report.json")))).unwrap();
    assert_eq!(
        value["performance_counters"],
        serde_json::to_value(report.sections.performance_counters().unwrap()).unwrap()
    );
    assert_eq!(value["performance_counters"][0]["population"], "shared-server");
    assert_eq!(value["performance_counters"][1]["population"], "selected-database");
    assert_eq!(value["performance_counters"][1]["source_state"], "unavailable");
    assert!(value["performance_counters"][1]["native_counter_rows"].is_null());
    assert!(value.get("operations").is_none(), "compact scan output does not include private original receipts");
}

use culprit_workspace::fixture_admission::recorded::suspect_page_history_section as suspect_history;

#[test]
fn section_headers_name_the_database_and_the_admitted_source() {
    let scan: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/report-sections/mssql-agent-and-suspect-pages.report.json"
    )))
    .unwrap();
    let output = serde_json::to_value(report_json(&scan, None)).unwrap();
    let golden: Value = serde_json::from_str(include_str!("../../tests/said/sections.json")).unwrap();
    assert_eq!(json!({ "sections": output["sections"], "job_section": output["job_section"] }), golden);
    for (path, header) in [
        ("/sections/0", &scan.sections.generic().next().unwrap().header),
        ("/job_section", &scan.sections.jobs().unwrap().header),
    ] {
        let database = serde_json::to_value(&header.provenance.database).unwrap();
        assert_eq!(database["location"]["host"], "agent.example");
        assert_eq!(output.pointer(&format!("{path}/header/provenance/database")), Some(&database));
    }
}

#[test]
fn compact_scan_history_stays_visible_without_an_event_finding_or_private_original_proof() {
    use culprit_workspace::fixture_admission::cases::SuspectPageHistoryCase;
    for case in SuspectPageHistoryCase::ALL {
        let mut scan = report();
        scan.findings.clear();
        let mut history = suspect_history(case);
        history.header.provenance = culprit_model::SectionProvenance {
            engine: scan.snapshot.server.engine.clone(),
            scan_id: Some(scan.snapshot.id.clone()),
            database: scan.snapshot.identity.clone(),
            taken_at: culprit_model::UtcInstant::parse(&scan.snapshot.taken_at).unwrap(),
        };
        assert!(history.header.provenance.database.is_some());
        let original = serde_json::to_value(&history).unwrap();
        scan.set_generic(vec![history.clone()]);
        let roster = culprit_portable_roster::builtin_roster();
        let admitted = culprit_workspace::resolve_report(&scan, &roster).unwrap();
        let published = disclosure::report(&admitted).unwrap();
        let output = serde_json::to_value(report_json(&published, Some(Path::new("saved-report.json")))).unwrap();
        assert_eq!(output["report_path"], "saved-report.json");
        let shown = &output["sections"][0];
        assert!(output["findings"].as_array().unwrap().is_empty());
        case.assert_public_section(shown, true);
        for key in ["observed_from", "observed_until"] {
            let value = shown["body"]["values"].as_array().unwrap().iter().find(|value| value["key"] == key).unwrap();
            assert_eq!(value["cell"], serde_json::to_value(history.value(key).unwrap()).unwrap());
        }
        let database = &history.header.provenance.database;
        assert_eq!(shown["header"]["provenance"]["database"], serde_json::to_value(database).unwrap());
        for private in [
            "private-member",
            "private-process",
            "private-database-guid",
            "manifest_sha256",
            "qualifiers",
            "native_source",
        ] {
            assert!(!shown.to_string().contains(private));
        }
        assert_eq!(serde_json::to_value(scan.sections.generic().next().unwrap()).unwrap(), original);
    }
}

#[test]
fn markdown_scan_preserves_historical_counts_and_limits_as_bounded_text_without_an_event_finding() {
    use culprit_workspace::fixture_admission::cases::SuspectPageHistoryCase;
    for case in SuspectPageHistoryCase::ALL {
        let mut scan = report();
        scan.findings.clear();
        let history = suspect_history(case);
        let expected = Section::Generic(&history).text();
        scan.set_generic(vec![history.clone()]);
        let output = markdown_report(&scan);
        assert!(output.contains(&expected));
        assert!(output.contains(&history.header.title.to_string()));
        assert!(output.contains(&history.body.summary.as_ref().unwrap().to_string()));
        for limitation in &history.header.limitations {
            assert!(output.contains(&limitation.to_string()));
        }
    }
    let mut scan = report();
    scan.findings.clear();
    let mut history = suspect_history(SuspectPageHistoryCase::Active);
    history.body.values.iter_mut().find(|value| value.key == "database").unwrap().cell =
        culprit_model::SectionCell::name("shop\n```\n<img src=x> [link](javascript:test)\u{1b}[31m");
    let original = serde_json::to_value(&history).unwrap();
    scan.set_generic(vec![history]);
    let output = markdown_report(&scan);
    let opening = output.lines().find(|line| line.starts_with("````") && line.ends_with("text")).unwrap();
    let fence = opening.strip_suffix("text").unwrap();
    assert_eq!(output.lines().last(), Some(fence));
    assert!(output.contains("<img src=x>"), "native labels are literal content inside the enclosing text fence");
    assert!(!output.contains('\u{1b}'));
    assert_eq!(serde_json::to_value(scan.sections.generic().next().unwrap()).unwrap(), original);
}

#[test]
fn cli_error_documents_add_only_the_rule_to_a_located_error() {
    use culprit_model::error_detail::DeliveryProblem;

    let plain = DeliveryProblem::Transport.error();
    let located = culprit_model::locate_error!(plain.clone(), "delivery.operation.deadline");
    for format in [Format::Json, Format::Text] {
        let out = Out::plain(format, None);
        let render = |error| {
            let mut bytes = vec![];
            out.write_error(&mut bytes, error, false);
            String::from_utf8(bytes).unwrap()
        };
        let without = render(&plain);
        let with = render(&located);
        if format == Format::Json {
            assert_eq!(with.replace("    \"locator\": \"delivery.operation.deadline\",\n", ""), without);
            let document: Value = serde_json::from_str(&with).unwrap();
            assert_eq!(document["error"]["locator"], "delivery.operation.deadline");
        } else {
            assert_eq!(with, format!("{without}Rule: delivery.operation.deadline\n"));
        }
    }
}

#[test]
fn service_text_and_json_show_the_storage_code_without_private_detail() {
    let path = std::env::current_exe().unwrap().join("private-service-directory-canary");
    let error = culprit_native_collector::collector::outbox::Outbox::create(
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        &path,
        Default::default(),
    )
    .err()
    .unwrap();
    let code = std::fs::create_dir(&path).unwrap_err().raw_os_error().unwrap();
    for (format, expected) in [(Format::Text, format!("OS error {code}")), (Format::Json, format!("\"os\": {code}"))] {
        let out = Out::plain(format, None);
        let mut bytes = Vec::new();
        out.write_error(&mut bytes, &error, false);
        let output = String::from_utf8(bytes).unwrap();
        assert!(output.contains(&expected), "{output}");
        assert!(!output.contains("private-service-directory-canary"));
        assert!(!output.contains("System detail"));
    }
}

#[test]
fn only_our_own_colors_reach_the_terminal() {
    use std::io::{Read, Seek};
    let shown = |format, name: &str| {
        let mut file = tempfile::tempfile().unwrap();
        let mut out = Out::plain(format, Some(file.try_clone().unwrap()));
        out.color = format == Format::Text;
        out.line(format_args!("{} {name}", out.red("blocked by")));
        out.text(name);
        out.event(name).unwrap();
        out.bytes(name.as_bytes()).unwrap();
        out.deliver(|writer| {
            write!(writer, "{name}").unwrap();
            Ok(())
        })
        .unwrap();
        out.flush().unwrap();
        file.rewind().unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        text
    };
    // The last part is a forged mark: its first character without the number of this process.
    let hostile = "it's \"app\"\u{1b}[31m\r\u{9b}2J\u{fdef}[31mshop";
    let clean = "it's \"app\"\\u{1b}[31m\\r\\u{9b}2J\\u{fdef}[31mshop";
    let rest = format!("{clean}{clean}\n{clean}{clean}");
    assert_eq!(shown(Format::Text, hostile), format!("\u{1b}[31mblocked by\u{1b}[0m {clean}\n{rest}"));
    assert_eq!(shown(Format::Md, hostile), format!("blocked by {clean}\n{rest}"));
    assert_eq!(shown(Format::Text, "SELECT 1\r\n\tFROM t").matches("SELECT 1\n\tFROM t").count(), 5);
}

#[test]
fn native_detail_is_only_in_immediate_text_error_output() {
    use culprit_model::error::{DatabaseCode, DatabaseFailure};
    let error = Error::database(
        culprit_model::error::ErrorCode::QueryFailed,
        DatabaseFailure::Syntax,
        DatabaseCode::sql_state("42601"),
    )
    .attach_native_detail("private-driver-canary \u{1b}[3m".into());
    for (format, immediate_operation, expected_detail) in [
        (Format::Json, false, false),
        (Format::Json, true, false),
        (Format::Text, false, false),
        (Format::Text, true, true),
    ] {
        let out = Out::plain(format, None);
        let mut bytes = vec![];
        out.write_error(&mut bytes, &error, immediate_operation);
        let output = String::from_utf8(bytes).unwrap();
        assert_eq!(output.contains("private-driver-canary"), expected_detail);
        assert!(!output.contains('\u{1b}'));
    }
}

#[test]
fn cli_error_diagnostics_render_a_typed_retry_delay() {
    let error = Error::internal("unchanged")
        .with_class(FailureClass::Http(HttpFailure::Throttled { retry_after_seconds: Some(23) }));
    assert_eq!(
        error_fields(json!(error), &error)["class"],
        json!({"http":{"kind":"throttled","retry_after_seconds":23}})
    );
    let lines: Vec<_> = diagnostic_lines(error.diagnostic()).collect();
    assert_eq!(lines, ["Failure class: http.throttled", "Retry after 23.0 s."]);
}

#[test]
fn a_read_that_ended_early_says_where_it_was_and_what_took_the_time() {
    use culprit_model::error::{ReadInterval, ReadStep, StepTime, StoppedRead, StoppedStatement, TimeLimit};
    let statement = StoppedStatement {
        template_id: "sample-template".into(),
        elapsed_ms: 1_000.0,
        first_row_ms: None,
        round_trip_ms: Some(20.0),
    };
    let read = StoppedRead {
        step: Some(ReadStep::Page),
        page: Some(2),
        stream: None,
        interval: None,
        statement: Some(statement.clone()),
        limit: Some(TimeLimit::Statement),
        refused: None,
        stop_confirmed: true,
        steps: vec![
            StepTime { step: ReadStep::Describe, elapsed_ms: 400.0 },
            StepTime { step: ReadStep::Page, elapsed_ms: 1_200.0 },
        ],
    };
    let lines = |read| {
        diagnostic_lines(Error::internal("unchanged").with_stopped_read(Some(read)).diagnostic()).collect::<Vec<_>>()
    };
    assert_eq!(
        lines(read.clone()),
        [
            "The read stopped at page 2.",
            "One statement reached its time limit.",
            "Statement sample-template ran for 1.0 s and sent no row.",
            "Time for each part: database and load 400 ms · pages 1.2 s",
            "The server has confirmed that the read is over.",
        ]
    );
    let statement = StoppedStatement { first_row_ms: Some(30.0), ..statement };
    let late = StoppedRead { limit: Some(TimeLimit::Capture), statement: Some(statement), ..read.clone() };
    assert_eq!(
        lines(late)[1..3],
        [
            "The whole read reached its time limit.",
            "Statement sample-template ran for 1.0 s. Its first row came after 30 ms.",
        ]
    );
    let interval = ReadInterval { from: "2026-07-01T09:00:00Z".into(), until: "2026-07-01T10:00:00Z".into() };
    let history = StoppedRead { stream: Some("query-runtime".into()), interval: Some(interval), ..read.clone() };
    assert_eq!(
        lines(history)[..2],
        [
            "The read stopped at page 2 of query-runtime.",
            "The read asked for the history from 2026-07-01T09:00:00Z until 2026-07-01T10:00:00Z.",
        ]
    );
    let recheck = StoppedRead { step: Some(ReadStep::Recheck), stream: Some("query-runtime".into()), ..read };
    assert_eq!(lines(recheck)[0], "The read stopped at its last check, after all pages.");
    // Without a word from the provider only what the collector saw itself is left.
    let silent = StoppedRead { stop_confirmed: false, ..StoppedRead::at_limit(TimeLimit::Capture) };
    assert_eq!(
        lines(silent),
        ["The whole read reached its time limit.", "The server hasn't confirmed that the read is over."]
    );
}

#[test]
fn a_read_whose_answer_was_refused_names_the_column_and_never_its_value() {
    use culprit_model::error::{ExpectedValue, FoundValue, ReadStep, RefusedAnswer, StoppedRead, StoppedStatement};
    let answer = RefusedAnswer::column("log_size", ExpectedValue::WholeNumber, FoundValue::OutOfRange);
    let refused = "The server's answer couldn't be used. Its column log_size should have a whole number, but the number \
                   was out of range.";
    let error = Error::internal("unchanged").with_refused_answer(answer.clone());
    let lines = |error: &Error| diagnostic_lines(error.diagnostic()).collect::<Vec<_>>();
    // An answer that came has ended the read, so there is nothing to confirm.
    assert_eq!(lines(&error), [refused]);
    let statement = StoppedStatement {
        template_id: "sample-template".into(),
        elapsed_ms: 20.0,
        first_row_ms: Some(20.0),
        round_trip_ms: None,
    };
    let read = StoppedRead {
        step: Some(ReadStep::Page),
        page: Some(1),
        statement: Some(statement),
        refused: Some(answer),
        stop_confirmed: false,
        ..StoppedRead::ended()
    };
    assert_eq!(
        lines(&error.with_stopped_read(Some(read))),
        [
            "The read stopped at page 1.",
            refused,
            "Statement sample-template ran for 20 ms. Its first row came after 20 ms.",
            "The server hasn't confirmed that the read is over.",
        ]
    );
}

#[test]
fn the_reason_of_a_refused_read_is_one_of_its_lines() {
    let refusal = culprit_model::error::SourceRefusal::unapproved_release("PostgreSQL 17", &["PostgreSQL 18"]);
    let error = refusal.clone().into_error();
    assert_eq!(diagnostic_lines(error.diagnostic()).collect::<Vec<_>>(), [refusal.message().render()]);
}

#[test]
fn cli_storage_diagnostics_use_the_admitted_namespace_display() {
    let (kind, native) = StorageCode::classify_local_journal(13).unwrap();
    let error = Error::internal("unchanged").with_class(FailureClass::Io { kind, code: Some(native) });
    assert_eq!(diagnostic_lines(error.diagnostic()).last().as_deref(), Some("SQLite error 13"));
    let error = Error::internal("unchanged")
        .with_class(FailureClass::Io { kind: culprit_model::error::IoFailure::Other, code: Some(StorageCode::Os(13)) });
    let expected = t!("cli.error.os_code", code = "13");
    assert_eq!(diagnostic_lines(error.diagnostic()).last().as_deref(), Some(expected.as_str()));
}

#[test]
fn public_plan_operators_remain_stable_across_redacted_consumers() {
    use culprit_model::plan::NodeKind::*;
    let kinds = [Scan, Seek, Lookup, Join, Sort, Aggregate, Spool, Parallelism, Modify, Compute, Other];
    assert_eq!(
        kinds.map(|kind| kind.public_operator()),
        ["Scan", "Seek", "Lookup", "Join", "Sort", "Aggregate", "Spool", "Parallelism", "Modify", "Compute", "Other"]
    );
}

#[test]
fn environment_selectors_match_the_serialized_snapshot() {
    use Environment::*;
    for environment in [Production, Staging, Development, Local] {
        assert_eq!(json!(environment), environment.as_str());
    }
}

#[test]
fn report_json_has_one_version_and_shape_with_or_without_a_saved_path() {
    let report: Report = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
    let scanned = serde_json::to_value(report_json(&report, Some(Path::new("fixture.json")))).unwrap();
    let mut analyzed = serde_json::to_value(report_json(&report, None)).unwrap();
    assert_eq!(analyzed["schema_version"], 1);
    assert!(analyzed["snapshot"].is_object());
    assert!(analyzed["findings"].is_array());
    assert!(analyzed.get("report_path").is_none());
    assert!(analyzed.get("report").is_none());
    for key in ["index_configuration", "indexed_views", "source_acquisitions", "performance_counters"] {
        assert!(analyzed[key].is_array(), "missing required CLI v1 array {key}");
    }
    let generic = report.sections.generic().collect::<Vec<_>>();
    assert_eq!(analyzed.get("sections"), (!generic.is_empty()).then(|| json!(generic)).as_ref());
    assert!(analyzed.get("evidence").is_none());
    analyzed["report_path"] = json!("fixture.json");
    assert_eq!(analyzed, scanned);
}

#[test]
fn report_disclosure_removes_sql_literals_client_pii_and_identities_across_operational_and_report_fields() {
    use culprit_core::{MaintenanceProgressEntry, MaintenanceProgressReport, ReportEvidence, StatementWorkReport};
    use culprit_model::{
        ActivityKey, NativeActivityIdentity, NativeIdentity, NativeQueryIdentity,
        plan::{ActivityClient, DefinitionPayload},
    };
    use culprit_model::{
        CaptureIdentity,
        identity::{FocusedRequestBinding, FocusedRequestMembership},
    };
    use culprit_model::{
        ComponentVersion,
        analysis_provenance::{AnalysisOrigin, AnalysisProvenance, PipelineProvenance},
        coverage::{SourceOutcome, SourceState},
        identity::{BaselinePurpose, BaselineReference, DatabaseIdentity, ScanReference},
        wait_resources::{ObservedWaitResource, WaitResourceKind},
    };
    use culprit_mssql_portable::reports::page_waits::{
        PageWaitActivityReference, PageWaitBlockingBasis, PageWaitBlockingParticipation, PageWaitExplanation,
        PageWaitRecordedIncident, PageWaitRecordedRequest, PageWaitReport,
    };
    use culprit_mssql_portable::reports::storage::StorageReport;
    use culprit_mssql_portable::reports::task_space::{
        TaskAllocationActivity, TaskSpaceCurrentRequest, TaskSpaceExplanation, TaskSpaceReport,
    };
    use culprit_portable_roster::engine_ids;
    use culprit_protocol::reports::replication_report::ReplicationReport;
    use culprit_protocol::reports::wait_counter_report::WaitCounterReport;
    use culprit_protocol::{
        CollectionTarget, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity, ObservationReadContext,
        SourcePartition, TelemetryStream,
    };

    let native_context = |host: &str, db: &str| NativeReadContext {
        target: CollectionTarget::Database(DatabaseIdentity::server(engine_ids::MSSQL, db, host, 1433, None)),
        partition: SourcePartition::Target,
        observed_from: "2026-10-01T10:00:00Z".into(),
        observed_until: "2026-10-01T10:01:00Z".into(),
        database_writable: Some(true),
    };
    let evidence_ref = |scope: &str| DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: CaptureIdentity { observation_id: format!("obs-{scope}"), revision: None },
        manifest_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        source_scope_id: scope.into(),
        stream: TelemetryStream::ActivityObservations,
        native_key: NativeRecordIdentity::QueryDefinition(scope.into()),
        batch_id: "batch-1".into(),
        record_id: "rec-1".into(),
        payload_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        representation_version: 1,
        row_ordinal: 0,
    };
    let activity_key = |session: &str| ActivityKey {
        session: NativeActivityIdentity { id: session.into(), generation: "2026-10-01T09:00:00Z".into() },
        request: Some(NativeActivityIdentity { id: "1".into(), generation: "2026-10-01T10:00:00Z".into() }),
        transaction: None,
    };

    let mut r = report();
    // Tier 1: raw SQL & ActivityClient PII in task_space, page_waits, completed_spills,
    // query_compilation, page_server_reads.
    r.put_engine_fixture(culprit_mssql::own_reports::MssqlReport::TaskSpace(Box::new(TaskSpaceReport {
        source_state: Some(SourceState::Collected),
        source_reason: None,
        title: culprit_model::message!("view.task_space.title").into(),
        summary: culprit_model::i18n::ReportText::display_only("Task space summary"),
        limitations: vec![],
        entries: vec![TaskSpaceExplanation {
            observation_key: "task-1".into(),
            task: serde_json::from_value(json!({
                "session_id": "51",
                "request_id": "1",
                "execution_context_id": "0"
            }))
            .unwrap(),
            activity: TaskAllocationActivity::UserObjects,
            current_request: Some(TaskSpaceCurrentRequest {
                request: activity_key("51"),
                observed_from: "2026-10-01T10:00:00Z".into(),
                observed_until: "2026-10-01T10:01:00Z".into(),
                statement: DefinitionPayload::from_redacted_text(
                    "SELECT * FROM orders WHERE token = 'CANARY_TASK_SQL'".into(),
                ),
                client: Some(ActivityClient {
                    application: Some("canary-app-task".into()),
                    user: Some("canary-user-task".into()),
                    host: Some("canary-host-task.invalid".into()),
                }),
            }),
            title: culprit_model::i18n::ReportText::display_only("Task 51"),
            explanation: culprit_model::i18n::ReportText::display_only("Task explanation"),
            investigation: culprit_model::i18n::ReportText::display_only("Task investigate"),
            verify: culprit_model::i18n::ReportText::display_only("Task verify"),
        }],
    })));
    r.put_native_fixture(culprit_core::NativeDetail::PageWaits(Box::new(PageWaitReport {
        source_state: Some(SourceState::Collected),
        source_reason: None,
        title: culprit_model::message!("view.page_waits.title").into(),
        summary: "Page wait summary".into(),
        recorded_incident: Some(PageWaitRecordedIncident {
            original: evidence_ref("canary-page-incident-scope"),
            observed_at: "2026-10-01T10:00:00Z".into(),
            request: activity_key("52"),
            resource: ObservedWaitResource {
                kind: WaitResourceKind::MemoryPage,
                native: NativeIdentity::new("2:1:100"),
            },
            sql: DefinitionPayload::from_redacted_text("SELECT 'CANARY_PAGE_INCIDENT_SQL'".into()),
            code: None,
            client: Some(ActivityClient {
                application: Some("canary-app-incident".into()),
                user: Some("canary-user-incident".into()),
                host: Some("canary-host-incident.invalid".into()),
            }),
        }),
        limitations: vec![],
        entries: vec![PageWaitExplanation {
            observation_key: "pw-1".into(),
            request_key: activity_key("52"),
            task: None,
            resource: ObservedWaitResource {
                kind: WaitResourceKind::MemoryPage,
                native: NativeIdentity::new("2:1:100"),
            },
            recorded_request: Some(PageWaitRecordedRequest {
                original: evidence_ref("canary-page-req-scope"),
                observed_at: "2026-10-01T10:00:00Z".into(),
                request: activity_key("52"),
                sql: DefinitionPayload::from_redacted_text("SELECT 'CANARY_PAGE_REQ_SQL'".into()),
                code: None,
                client: Some(ActivityClient {
                    application: Some("canary-app-req".into()),
                    user: Some("canary-user-req".into()),
                    host: Some("canary-host-req.invalid".into()),
                }),
            }),
            blocking: PageWaitBlockingParticipation {
                basis: Some(PageWaitBlockingBasis {
                    source: "mssql.activity".into(),
                    context: native_context("canary-pagewait-host.invalid", "canary-pagewait-db"),
                    native_epoch: None,
                    observed_at: "2026-10-01T10:00:00Z".into(),
                    source_state: SourceState::Collected,
                    read_complete: true,
                    waiter: PageWaitActivityReference { activity: activity_key("52"), statement: None, evidence: None },
                }),
                reported_owners: vec![],
                contexts: vec![],
                context_count: 0,
                issues: vec![],
            },
            title: "Page wait".into(),
            explanation: culprit_model::i18n::ReportText::display_only("Page wait explanation"),
            investigation: culprit_model::i18n::ReportText::display_only("Page wait investigate"),
            verify: culprit_model::i18n::ReportText::display_only("Page wait verify"),
        }],
    })));
    r.put_native_fixture(culprit_core::NativeDetail::CompletedSpills(Box::new(
        culprit_mssql_portable::reports::statements::CompletedSpillReport {
            context: native_context("canary-spill-host.invalid", "canary-spill-db"),
            sources: vec![],
            read_complete: true,
            native_rows: 1,
            observed_rows: 1,
            definition_context: Some(native_context("canary-spill-def-host.invalid", "canary-spill-def-db")),
            definition_sources: vec![],
            definition_read_complete: Some(true),
            title: culprit_model::message!("view.completed_spills.title").into(),
            summary: "Spills".into(),
            limitations: vec![],
            entries: serde_json::from_value(json!([{
                "observation": {
                    "kind": "native-read",
                    "read_key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "observation_key": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                },
                "identity": {
                    "plan_handle": "0x06000500",
                    "sql_handle": "0x02000000",
                    "statement_start_bytes": 0,
                    "statement_end_bytes": -1,
                    "created_without_offset": "2026-10-01T09:00:00",
                    "plan_generation": "1"
                },
                "database_id": 5,
                "origin": "application",
                "reset": { "kind": "unknown" },
                "monitoring_template_id": null,
                "state": "recorded-spills",
                "statement_binding": "matched",
                "definition": null,
                "statement_preview": "SELECT * FROM billing WHERE key = 'CANARY_SPILL_SQL'",
                "statement_preview_truncated": false,
                "statement_unavailable": null,
                "title": "Spill entry",
                "explanation": "Spill explanation",
                "metrics": [],
                "investigation": "Spill investigate",
                "verify": "Spill verify"
            }]))
            .unwrap(),
        },
    )));
    r.put_native_fixture(culprit_core::NativeDetail::QueryCompilation(Box::new(
        culprit_mssql_portable::reports::compilation::CompilationReport {
            source_state: Some(culprit_model::coverage::SourceState::Collected),
            source_reason: None,
            title: culprit_model::message!("view.compilation.title").into(),
            summary: "Compilation summary".into(),
            limitations: vec![],
            entries: serde_json::from_value(json!([{
                "observation_key": "comp-1",
                "identity": NativeQueryIdentity { query_id: "100".into(), qualifiers: Default::default() },
                "title": "Compilation entry",
                "explanation": "Compilation explanation",
                "metrics": [],
                "investigation": "Compilation investigate",
                "verify": "Compilation verify",
                "statement": {
                    "binding": "matched",
                    "definition": evidence_ref("canary-compile-scope"),
                    "origin": "application",
                    "monitoring_template_id": null,
                    "preview": "SELECT * FROM users WHERE ssn = 'CANARY_COMPILE_SQL'",
                    "preview_truncated": false,
                    "unavailable": null,
                    "unavailable_explanation": null,
                    "explanation": "Matched"
                }
            }]))
            .unwrap(),
            definition_read: None,
            comparison: None,
        },
    )));
    r.put_native_fixture(culprit_core::NativeDetail::PageServerReads(Box::new(
        culprit_core::page_server_read_report::PageServerReadReport {
            source: "query_store".into(),
            availability: serde_json::from_value(json!("available")).unwrap(),
            read_complete: true,
            selected_rows: Some(1),
            observed_rows: 1,
            presentation_limited: false,
            source_state: Some(culprit_model::coverage::SourceState::Collected),
            source_reason: None,
            title: culprit_model::message!("view.page_server_reads.title").into(),
            summary: "Page server reads summary".into(),
            limitations: vec![],
            entries: serde_json::from_value(json!([{
                "identity": {
                    "kind": "recorded-plan",
                    "query_label": "q1",
                    "plan_label": "p1",
                    "native_plan": null,
                    "native_fragment": null,
                    "native_fragments": "1",
                    "execution_type": null
                },
                "executions": "10",
                "explanation": {
                    "availability": "available",
                    "title": "Reads",
                    "summary": "Summary",
                    "metrics": [],
                    "limitations": [],
                    "investigate": "Investigate",
                    "verify": "Verify"
                },
                "statement": {
                    "binding": "matched",
                    "definition": evidence_ref("canary-pagesrv-scope"),
                    "origin": "application",
                    "monitoring_template_id": null,
                    "preview": "SELECT * FROM ledger WHERE acct = 'CANARY_PAGESRV_SQL'",
                    "preview_truncated": false,
                    "unavailable": null,
                    "unavailable_explanation": null,
                    "explanation": "Matched"
                }
            }]))
            .unwrap(),
            runtime_read: None,
            reference_coverage: None,
            definition_read: None,
        },
    )));

    // Tier 2: host, server, database, pool, object, session identities across report sections.
    r.put_native_fixture(culprit_core::NativeDetail::Storage(Box::new(StorageReport {
        target: CollectionTarget::Database(DatabaseIdentity::server(
            engine_ids::MSSQL,
            "canary-storage-db",
            "canary-storage-host.invalid",
            1433,
            None,
        )),
        context: ObservationReadContext::Native {
            context: Box::new(native_context("canary-storage-ctx.invalid", "canary-storage-ctx-db")),
        },
        native_sources: vec![],
        sources: vec![],
        source_state: SourceState::Collected,
        read_complete: true,
        native_rows: 0,
        observed_rows: 0,
        presented_rows: 0,
        entries_limited: false,
        file_summary: None,
        title: culprit_model::message!("view.storage.title").into(),
        summary: "Storage summary".into(),
        limitations: vec![],
        entries: vec![],
    })));
    r.put_native_fixture(culprit_core::NativeDetail::TableMemory(vec![
        culprit_mssql_portable::reports::table_memory::TableMemoryReport {
            original: serde_json::from_value(json!({
                "context": native_context("canary-tablemem-host.invalid", "canary-tablemem-db"),
                "target": { "database_id": 5, "object_id": 99, "created_without_offset": "2026-10-01T09:00:00" },
                "metadata": {
                    "observed_at": "2026-10-01T10:00:00Z",
                    "schema": "canary_tablemem_schema",
                    "name": "canary_tablemem_table",
                    "memory_optimized": true,
                    "xtp_supported": true,
                    "dmv_permission": true,
                    "metadata_visible": true,
                    "layout_available": true
                }
            }))
            .unwrap(),
            source: SourceOutcome {
                source: culprit_model::SourceId::try_from("mssql.table_memory".to_string()).unwrap(),
                state: SourceState::Collected,
                reason: None,
            },
            read_complete: true,
            native_rows: Some(1),
            observed_rows: 1,
            title: culprit_model::message!("view.table_memory.title").into(),
            summary: "Table memory canary_tablemem_schema.canary_tablemem_table".into(),
            metrics: vec![],
            limitations: vec![],
        },
    ]));
    r.put_native_fixture(culprit_core::NativeDetail::CompilerAdmission(Box::new(
        culprit_mssql_portable::reports::admission::CompilerAdmissionReport {
            source_state: Some(culprit_model::coverage::SourceState::Collected),
            source_reason: None,
            title: culprit_model::message!("view.compiler_admission.title").into(),
            summary: "Compiler admission summary".into(),
            limitations: vec![],
            waiters: serde_json::from_value(json!([{
                "observation_key": "w1",
                "activity": activity_key("canary-compiler-session"),
                "title": "Waiter",
                "explanation": "Waiting",
                "investigation": "Check",
                "verify": "Verify"
            }]))
            .unwrap(),
            gateways: serde_json::from_value(json!([{
                "observation_key": "g1",
                "identity": NativeIdentity::new("canary-compiler-gateway"),
                "title": "Gateway",
                "explanation": "Gateway"
            }]))
            .unwrap(),
        },
    )));
    r.put_shared_fixture(culprit_core::SharedDetail::WaitCounters(Box::new(WaitCounterReport {
        context: Some(ObservationReadContext::Native {
            context: Box::new(native_context("canary-wait-host.invalid", "canary-wait-db")),
        }),
        sources: vec![],
        read_complete: true,
        native_rows: 0,
        observed_rows: 0,
        presented_rows: 0,
        entries_limited: false,
        title: culprit_model::message!("view.wait_counters.title").into(),
        summary: "Wait counters summary".into(),
        limitations: vec![],
        entries: vec![],
    })));
    r.put_shared_fixture(culprit_core::SharedDetail::Replication(Box::new(ReplicationReport {
        context: ObservationReadContext::Native {
            context: Box::new(native_context("canary-repl-host.invalid", "canary-repl-db")),
        },
        sources: vec![],
        read_complete: true,
        native_rows: 0,
        observed_rows: 0,
        state_rows: 0,
        presented_rows: 0,
        entries_limited: false,
        title: culprit_model::message!("view.replication.title").into(),
        summary: "Replication summary".into(),
        limitations: vec![],
        entries: vec![],
    })));
    r.put_shared_fixture(culprit_core::SharedDetail::StatementWork(Box::new(StatementWorkReport {
        source: "mssql.statement_work".into(),
        context: Some(Box::new(native_context("canary-stmtwork-host.invalid", "canary-stmtwork-db"))),
        source_state: Some(SourceState::Collected),
        source_reason: None,
        title: culprit_model::message!("view.statement_work.title").into(),
        summary: "Statement work summary".into(),
        limitations: vec![],
        entries: vec![],
    })));
    r.put_shared_fixture(culprit_core::SharedDetail::MaintenanceProgress(Box::new(MaintenanceProgressReport {
        source: "pg.maintenance".into(),
        context: native_context("canary-maint-host.invalid", "canary-maint-db"),
        source_state: SourceState::Collected,
        source_reason: None,
        read_complete: true,
        native_rows: 1,
        observed_rows: 1,
        binding: FocusedRequestBinding::Independent,
        membership: FocusedRequestMembership::Observed,
        title: culprit_model::message!("view.maintenance_progress.title").into(),
        summary: "Maintenance summary".into(),
        limitations: vec![],
        entries: vec![MaintenanceProgressEntry {
            observation_key: "m1".into(),
            actor: activity_key("55"),
            database_oid: "16384".into(),
            relation: Some(NativeIdentity::new("canary-maint-relation")),
            index: Some(NativeIdentity::new("canary-maint-index")),
            command: serde_json::from_value(serde_json::json!("create-index")).unwrap(),
            phase: "building".into(),
            wait: None,
            title: "Build".into(),
            explanation: culprit_model::i18n::Message::from("Building").into(),
            metrics: vec![],
            investigation: culprit_model::i18n::Message::from("Check").into(),
            verify: culprit_model::i18n::Message::from("Verify").into(),
        }],
    })));
    // Report-level provenance baseline database & raw evidence snapshot.
    r.provenance = AnalysisProvenance {
        analyzer: ComponentVersion { component: "culprit".into(), version: Some("0.6.5".into()), revision: None },
        pipeline: PipelineProvenance { prepare: vec![], checks: vec![], refine: vec![] },
        extensions: vec![],
        origin: AnalysisOrigin::Snapshot,
        collection: None,
        previous_analyzer: None,
        baselines: vec![BaselineReference {
            purpose: BaselinePurpose::WorkloadTrend,
            scan: ScanReference {
                id: Some("baseline-1".into()),
                taken_at: "2026-10-01T09:00:00Z".into(),
                database: Some(DatabaseIdentity::server(
                    engine_ids::MSSQL,
                    "canary-baseline-db",
                    "canary-baseline-host.invalid",
                    1433,
                    None,
                )),
            },
            measurement: None,
        }],
    };
    assert_rejected_detail_title(&r, "table_memory", "Table memory canary_tablemem_schema.canary_tablemem_table");
    let mut evidence_snapshot = r.snapshot.clone();
    let first =
        evidence_snapshot.workload.as_mut().and_then(|workload| workload.queries.first_mut()).expect("fixture query");
    first.text =
        "SELECT * FROM secrets WHERE host = 'canary-evidence-host.invalid' AND code = 'CANARY_EVIDENCE_SQL'".into();
    r.evidence = Some(ReportEvidence { input: Box::new(evidence_snapshot), collected: None, recorded_changes: vec![] });

    let roster = culprit_portable_roster::builtin_roster();
    let admitted = culprit_workspace::resolve_report(&r, &roster).unwrap();
    let published = disclosure::report(&admitted).unwrap();
    assert!(published.evidence.is_none());
    assert!(published.sections.job_history().is_none());

    let json_out = serde_json::to_string(&report_json(&published, None)).unwrap();
    let md_out = markdown_report(&published);
    let text_out = culprit_workspace::presentation::native::scan_text(&published.sections, true).join("\n");

    assert!(published.sections.section("task_space").is_none(), "a section that the shared scan has no evidence for");
    let names = ["canary-baseline-host.invalid", "canary-baseline-db"];
    assert_eq!(names.into_iter().filter(|name| !json_out.contains(name)).collect::<Vec<_>>(), [""; 0]);
    // Raw words and the evidence behind a report stay out.
    let canaries = [
        "CANARY_TASK_SQL",
        "CANARY_PAGE_INCIDENT_SQL",
        "canary-app-incident",
        "canary-user-incident",
        "canary-host-incident.invalid",
        "canary-page-incident-scope",
        "CANARY_PAGE_REQ_SQL",
        "canary-app-req",
        "canary-user-req",
        "canary-host-req.invalid",
        "canary-page-req-scope",
        "canary-pagewait-host.invalid",
        "canary-pagewait-db",
        "CANARY_SPILL_SQL",
        "canary-spill-host.invalid",
        "canary-spill-db",
        "canary-spill-def-host.invalid",
        "CANARY_COMPILE_SQL",
        "canary-compile-scope",
        "CANARY_PAGESRV_SQL",
        "canary-pagesrv-scope",
        "canary-storage-host.invalid",
        "canary-storage-db",
        "canary-storage-ctx.invalid",
        "canary-tablemem-host.invalid",
        "canary-tablemem-db",
        "canary_tablemem_schema",
        "canary_tablemem_table",
        "canary-compiler-session",
        "canary-compiler-gateway",
        "canary-wait-host.invalid",
        "canary-repl-host.invalid",
        "canary-stmtwork-host.invalid",
        "canary-maint-host.invalid",
        "canary-maint-relation",
        "canary-maint-index",
        "canary-evidence-host.invalid",
        "CANARY_EVIDENCE_SQL",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ];
    for (surface, body) in [("json", &json_out), ("markdown", &md_out), ("text", &text_out)] {
        for canary in canaries {
            assert!(!body.contains(canary), "{surface} output leaked canary `{canary}`");
        }
    }
}

#[test]
fn a_shared_report_names_the_scans_that_it_was_compared_with() {
    use culprit_model::{
        ComponentVersion, MeasurementScope,
        analysis_provenance::{AnalysisOrigin, AnalysisProvenance, PipelineProvenance},
        identity::{BaselinePurpose, BaselineReference, DatabaseIdentity, NativeIdentity, ScanReference},
        time::{MeasurementContext, MeasurementPeriod, MeasurementSource, ResetMarker},
    };
    use culprit_portable_roster::engine_ids;

    let mut r = report();
    let mut server_db = DatabaseIdentity::server(
        engine_ids::MSSQL,
        "canary-base-srv-db",
        "canary-base-srv-host.invalid",
        14331,
        Some("CANARY_BASE_INSTANCE".into()),
    );
    server_db.incarnation = Some("canary-base-incarnation".into());

    let mut meas_server_db = DatabaseIdentity::server(
        engine_ids::MSSQL,
        "canary-meas-srv-db",
        "canary-meas-srv-host.invalid",
        14332,
        Some("CANARY_MEAS_INSTANCE".into()),
    );
    meas_server_db.incarnation = Some("canary-meas-incarnation".into());

    let meas_file_db =
        DatabaseIdentity::file(engine_ids::MSSQL, "canary-meas-file-db", "/canary/private/baseline-path.mdf".into());

    r.provenance = AnalysisProvenance {
        analyzer: ComponentVersion { component: "culprit".into(), version: Some("0.6.5".into()), revision: None },
        pipeline: PipelineProvenance { prepare: vec![], checks: vec![], refine: vec![] },
        extensions: vec![],
        origin: AnalysisOrigin::Snapshot,
        collection: None,
        previous_analyzer: None,
        baselines: vec![
            BaselineReference {
                purpose: BaselinePurpose::WorkloadTrend,
                scan: ScanReference {
                    id: Some("canary-baseline-scan-id-1".into()),
                    taken_at: "2026-10-01T09:00:00Z".into(),
                    database: Some(server_db),
                },
                measurement: Some(MeasurementContext {
                    database: meas_server_db,
                    source: MeasurementSource::Named("canary-meas-source-server".into()),
                    population: Some(
                        NativeIdentity::new("canary-meas-pop-id").qualified("owner", "canary-meas-pop-qual"),
                    ),
                    scope: MeasurementScope::Database,
                    period: MeasurementPeriod::Unknown,
                    reset: ResetMarker::Generation("canary-meas-reset-gen".into()),
                }),
            },
            BaselineReference {
                purpose: BaselinePurpose::Operations,
                scan: ScanReference {
                    id: Some("canary-baseline-scan-id-2".into()),
                    taken_at: "2026-10-01T08:00:00Z".into(),
                    database: None,
                },
                measurement: Some(MeasurementContext {
                    database: meas_file_db,
                    source: MeasurementSource::Named("canary-meas-source-file".into()),
                    population: None,
                    scope: MeasurementScope::Database,
                    period: MeasurementPeriod::Unknown,
                    reset: ResetMarker::Unknown,
                }),
            },
        ],
    };

    let roster = culprit_portable_roster::builtin_roster();
    let admitted = culprit_workspace::resolve_report(&r, &roster).unwrap();
    let published = disclosure::report(&admitted).unwrap();

    assert_eq!(published.provenance.baselines, r.provenance.baselines);

    let raw_report_json = serde_json::to_string(&published).unwrap();
    for name in ["canary-baseline-scan-id-1", "canary-base-srv-db", "canary-base-srv-host.invalid"] {
        assert!(raw_report_json.contains(name), "a shared report hides `{name}`");
    }
}

#[test]
fn a_shared_report_names_what_a_finding_is_about_and_hides_untyped_words() {
    use culprit_model::{
        Counter, FileKind, FindingId, GenericSection, LocalizedText, SectionCell, SectionStatus, UtcInstant,
        coverage::SourceState,
        finding::{CatalogObjectRef, Subject, SubjectKind},
        refinement::{RefinementDecision, RefinementOutcome},
    };
    use culprit_model::{
        SectionBody, SectionColumn, SectionEntry, SectionHeader, SectionProvenance, SectionReason, SectionSource,
        SectionTable, SectionValue, SourceId, resources::FileReference,
    };
    use std::collections::BTreeMap;

    let mut r = report();
    let file_context = r.snapshot.pressure.as_ref().unwrap().files[0].context.clone();
    // Plant identity canaries on a table finding and a database finding with storage + cleanup facts.
    let table_finding = r
        .findings
        .iter_mut()
        .find(|f| f.subject.kind == SubjectKind::Table)
        .expect("mssql fixture has a table finding");
    table_finding.id = FindingId::parse("missing-index:canary_schema.canary_orders(canary_col)").unwrap();
    table_finding.subject = Subject { kind: SubjectKind::Table, name: "canary_schema.canary_orders".into() };
    table_finding.facts.table = Some("canary_schema.canary_orders".into());
    table_finding.facts.catalog_refs = vec![
        CatalogObjectRef::Table { schema: "canary_schema".into(), table: "canary_orders".into() },
        CatalogObjectRef::Index {
            schema: "canary_schema".into(),
            table: "canary_orders".into(),
            index: "ix_canary_secret".into(),
        },
    ];
    table_finding.facts.histogram_columns = vec!["canary_hist_col".into()];
    table_finding.facts.index_keys = vec!["canary_idx_key".into()];
    table_finding.facts.storage_files = vec![FileReference {
        name: "/canary/private/storage/orders.mdf".into(),
        kind: FileKind::Data,
        context: file_context,
        database: Some("canary_storage_db".into()),
        scope: None,
        stats_reset: None,
        write_operation: None,
    }];
    table_finding.facts.cleanup_holder = Some("canary_cleanup_slot".into());
    table_finding.facts.cleanup_retention_key = Some("canary_retention_key".into());

    let query_finding_id =
        r.findings.iter().find(|f| f.subject.kind == SubjectKind::Query).expect("query finding").id.to_string();

    r.refinement = vec![
        RefinementDecision {
            rule: "cover-missing-index".into(),
            finding: "missing-index:canary_schema.canary_orders(canary_col)".into(),
            outcome: RefinementOutcome::Absorbed { into: "duplicate-index:canary_schema.canary_orders.ix_old".into() },
            queries: vec!["138".into()],
            tables: vec!["canary_schema.canary_orders".into()],
        },
        RefinementDecision {
            rule: "columns-covered".into(),
            finding: query_finding_id.clone(),
            outcome: RefinementOutcome::ColumnsCovered {
                by: vec!["missing-index:canary_schema.canary_orders(canary_col)".into()],
                columns: vec!["canary_covered_col".into()],
            },
            queries: vec![],
            tables: vec![],
        },
    ];

    r.snapshot.id = "canary-non-timestamp-scan-id".into();
    r.rebind_section_provenance();
    r.set_generic(vec![GenericSection {
        header: SectionHeader {
            id: "suspect_pages".into(),
            title: LocalizedText::engine("CANARY_UNCATALOGED_SECTION_TITLE"),
            provenance: SectionProvenance {
                engine: r.snapshot.server.engine.clone(),
                scan_id: Some(r.snapshot.id.clone()),
                database: r.snapshot.identity.clone(),
                taken_at: UtcInstant::parse(&r.snapshot.taken_at).unwrap(),
            },
            status: SectionStatus::Partial,
            sources: vec![SectionSource {
                source: SourceId::parse("suspect_pages").unwrap(),
                state: Some(SourceState::Partial),
            }],
            observed_rows: Some(2),
            unavailable_reasons: vec![SectionReason {
                source: SourceId::parse("suspect_pages").unwrap(),
                message: LocalizedText::engine("CANARY_SECTION_REASON_TEXT"),
            }],
            limitations: vec![LocalizedText::engine("CANARY_SECTION_LIMITATION")],
        },
        body: SectionBody {
            summary: Some(LocalizedText::engine("CANARY_SECTION_SUMMARY")),
            values: vec![
                SectionValue {
                    key: "database".into(),
                    label: LocalizedText::engine("CANARY_DB_LABEL"),
                    cell: SectionCell::name("canary_section_db"),
                },
                SectionValue {
                    key: "retained_rows".into(),
                    label: LocalizedText::new(culprit_model::message!("view.suspect_pages.retained")),
                    cell: SectionCell::Counter { value: Counter::new(42) },
                },
            ],
            entries: vec![SectionEntry {
                title: LocalizedText::engine("CANARY_ENTRY_TITLE"),
                explanation: LocalizedText::engine("CANARY_ENTRY_EXPLANATION"),
                values: vec![SectionValue {
                    key: "table".into(),
                    label: LocalizedText::engine("CANARY_ENTRY_VAL_LABEL"),
                    cell: SectionCell::name("canary_entry_table"),
                }],
                investigation: vec![LocalizedText::engine("CANARY_ENTRY_INVESTIGATION")],
                verification: vec![LocalizedText::engine("CANARY_ENTRY_VERIFICATION")],
            }],
            tables: vec![SectionTable {
                columns: vec![SectionColumn {
                    key: "database".into(),
                    label: LocalizedText::engine("CANARY_COL_LABEL"),
                }],
                rows: vec![BTreeMap::from([(
                    "database".into(),
                    SectionCell::Text { text: LocalizedText::engine("canary_table_cell_db") },
                )])],
            }],
            prose: vec![LocalizedText::engine("CANARY_SECTION_PROSE")],
        },
    }]);

    let roster = culprit_portable_roster::builtin_roster();
    let admitted = culprit_workspace::resolve_report(&r, &roster).unwrap();
    let published = disclosure::report(&admitted).unwrap();

    // Identity-free query finding ID stays unchanged.
    assert!(published.findings.iter().any(|f| f.id == query_finding_id.as_str()));
    let sec = published.sections.generic().next().unwrap();
    assert_eq!(published.snapshot.id, r.snapshot.id);
    assert_eq!(sec.header.provenance.scan_id.as_deref(), Some(published.snapshot.id.as_str()));
    // Exact count survives in section body.
    assert_eq!(sec.body.values[1].cell, SectionCell::Counter { value: Counter::new(42) });
    assert_eq!(sec.body.values[1].label.text(), culprit_model::t!("view.suspect_pages.retained"));

    let raw_json = serde_json::to_string(&published).unwrap();
    let cli_json = serde_json::to_string(&report_json(&published, None)).unwrap();
    let cli_md = markdown_report(&published);
    // A name is shown where a typed field holds it. Words without a type stay hidden.
    for name in [
        "canary_schema",
        "canary_orders",
        "ix_canary_secret",
        "canary_hist_col",
        "canary_idx_key",
        "canary_covered_col",
        "/canary/private/storage/orders.mdf",
        "canary_storage_db",
        "canary_cleanup_slot",
        "canary_retention_key",
        "ix_old",
        "canary-non-timestamp-scan-id",
        "canary_section_db",
        "canary_entry_table",
    ] {
        assert!(raw_json.contains(name), "{name}");
    }
    for (surface, body) in [("report_json", &raw_json), ("cli_json", &cli_json), ("cli_md", &cli_md)] {
        for canary in [
            "CANARY_UNCATALOGED_SECTION_TITLE",
            "CANARY_SECTION_REASON_TEXT",
            "CANARY_SECTION_LIMITATION",
            "CANARY_SECTION_SUMMARY",
            "CANARY_DB_LABEL",
            "CANARY_ENTRY_TITLE",
            "CANARY_ENTRY_EXPLANATION",
            "CANARY_ENTRY_VAL_LABEL",
            "CANARY_ENTRY_INVESTIGATION",
            "CANARY_ENTRY_VERIFICATION",
            "CANARY_COL_LABEL",
            "canary_table_cell_db",
            "CANARY_SECTION_PROSE",
        ] {
            assert!(!body.contains(canary), "{surface} leaked `{canary}`");
        }
    }
}

/// Title substitution is rejected before disclosure. The valid report still carries
/// these private markers in its summaries so the disclosure checks exercise both paths.
fn assert_rejected_detail_title(report: &Report, id: &str, title: &str) {
    let source = report.sections.iter().find(|section| section.header().id == id).unwrap();
    let mut wire = serde_json::to_value(source).unwrap();
    // A report that only one engine has says whose it is, and then holds the same.
    let place = if wire["detail"].get("report").is_some() { "/detail/report/body" } else { "/detail/body" };
    let body = wire.pointer_mut(place).expect("a report has a body");
    let item = if body.is_array() { &mut body[0] } else { body };
    *item.get_mut("title").expect("its body has a title") = serde_json::json!(title);
    wire["header"]["title"] = serde_json::json!({"text": title});
    let forged: culprit_core::ReportSection = serde_json::from_value(wire).unwrap();
    assert!(culprit_core::SectionSet::default().insert(forged).is_err());
}

#[test]
fn redacted_report_masks_summary_identities_nested_operational_fields_and_snapshot_canaries() {
    use culprit_model::CaptureIdentity;
    use culprit_model::catalog::{TableDdl, TableDdlItem};
    use culprit_model::finding::{ForeignKeyIndex, IndexNote, PlanIndexUse};
    use culprit_model::i18n::Message;
    use culprit_model::workload::StatementActivity;
    use culprit_model::{
        ActivityKey, ActivityScopeBasis, NativeActivityIdentity, NativeIdentity, NativeQueryIdentity, Severity,
        plan::DefinitionPayload,
    };
    use culprit_model::{
        FindingId, Metric,
        check_evidence::{CheckAssessment, CheckStatus},
        coverage::SourceState,
        wait_resources::{ObservedWaitResource, WaitResourceKind},
    };
    use culprit_mssql_portable::reports::page_waits::PageWaitTaskReference;
    use culprit_mssql_portable::reports::page_waits::{
        PageWaitActivityReference, PageWaitBlockingContext, PageWaitBlockingParticipation, PageWaitExplanation,
        PageWaitReport,
    };
    use culprit_mssql_portable::reports::task_space::{
        TaskAllocationActivity, TaskSpaceCurrentRequest, TaskSpaceExplanation, TaskSpaceReport,
    };
    use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream};
    use culprit_workspace::export::{ExportOptions, report_html_in, report_markdown_in};
    use std::collections::BTreeMap;

    let evidence_ref = |scope: &str| DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: CaptureIdentity { observation_id: format!("obs-{scope}"), revision: None },
        manifest_sha256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
        source_scope_id: scope.into(),
        stream: TelemetryStream::ActivityObservations,
        native_key: NativeRecordIdentity::QueryDefinition(scope.into()),
        batch_id: "batch-canary".into(),
        record_id: "rec-canary".into(),
        payload_sha256: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
        representation_version: 1,
        row_ordinal: 0,
    };

    let mut r = report();

    // Snapshot canaries: query parameters, plan compiled text, column default, index filter.
    let first = r.snapshot.workload.as_mut().and_then(|workload| workload.queries.first_mut()).expect("fixture query");
    first.parameters = Some("@p nvarchar(40) = N'CANARY_QUERY_PARAM_SECRET'".into());
    first.plans.first_mut().expect("fixture plan").compiled = Some("CANARY_COMPILED_PLAN_PARAM".into());
    if let Some(column) = r.snapshot.columns.first_mut() {
        column.default = Some("'CANARY_COL_DEFAULT_SECRET'".into());
    }
    if let Some(index) = r.snapshot.indexes.first_mut() {
        index.filter = Some("status = 'CANARY_INDEX_FILTER_SECRET'".into());
    }

    // Summary canaries across every text & identity field.
    r.summary.headline = "Headline for secret_customer_db".into();
    r.summary.headline_message = Some(Message::from("CANARY_HEADLINE_MSG"));
    r.summary.takeaway = Some("Takeaway on secret_customer_table".into());
    r.summary.takeaway_message = Some(Message::from("CANARY_TAKEAWAY_MSG"));
    r.summary.no_workload = Some("No workload for secret_customer_db".into());
    r.summary.no_workload_message = Some(Message::from("CANARY_NO_WORKLOAD_MSG"));
    let cost = &mut r.summary.workload_assessment.as_mut().expect("fixture assessment").statements[0].cost;
    cost.runs = "CANARY_COST_RUNS".into();
    cost.over = Some("CANARY_COST_OVER".into());
    cost.totals = Some("CANARY_COST_TOTALS".into());
    cost.activity = Some(StatementActivity {
        runs: 3.0,
        time_ms: 15.0,
        incomplete: false,
        over: "CANARY_COST_ACTIVITY_OVER".into(),
    });
    r.summary.index_notes = vec![IndexNote {
        schema: "canary_note_schema".into(),
        table: "canary_note_table".into(),
        index: "ix_canary_note_index".into(),
        tone: Severity::Medium,
        text: "CANARY_INDEX_NOTE_TEXT".into(),
        finding: Some(
            FindingId::parse("unused-index:canary_note_schema.canary_note_table.ix_canary_note_index").unwrap(),
        ),
    }];
    r.summary.index_counting = "CANARY_INDEX_COUNTING_PERIOD".into();
    r.summary.foreign_key_indexes = vec![ForeignKeyIndex {
        schema: "canary_fk_schema".into(),
        table: "canary_fk_table".into(),
        name: "fk_canary_secret_ref".into(),
        indexed: Some(false),
    }];
    r.summary.table_ddls = vec![TableDdl::from_items(
        "canary_ddl_schema",
        "canary_ddl_table",
        false,
        vec![
            TableDdlItem::sql(culprit_model::SuggestedSql::engine_statement(
                "CREATE TABLE canary_ddl_database.shop.orders (code TEXT DEFAULT 'CANARY_DDL_TEXT_SECRET')",
            )),
            TableDdlItem::sql(culprit_model::SuggestedSql::engine_statement(
                "CREATE INDEX ix_secret ON t(c) WHERE c = 'CANARY_DDL_ITEM_SECRET'",
            )),
            TableDdlItem::note(Message::from("CANARY_DDL_ITEM_NOTE")),
        ],
    )];
    r.summary.index_usage = vec![PlanIndexUse {
        schema: "canary_usage_schema".into(),
        table: "canary_usage_table".into(),
        index: "ix_canary_usage".into(),
        query_id: "100".into(),
        ops: vec!["Index Seek".into()],
    }];

    // Assessment reason canary.
    r.assessments = vec![CheckAssessment {
        check: culprit_model::CheckId::from_static("unused-index"),
        title: "Unused index".into(),
        status: CheckStatus::InsufficientEvidence,
        reason: Some(culprit_model::LocalizedText::engine("CANARY_ASSESSMENT_REASON")),
        reason_about: Vec::new(),
        assessed_queries: vec![],
        unlisted: Vec::new(),
        limits: Vec::new(),
    }];

    // Nested task_space canaries.
    r.put_engine_fixture(culprit_mssql::own_reports::MssqlReport::TaskSpace(Box::new(TaskSpaceReport {
        source_state: Some(SourceState::Collected),
        source_reason: Some(culprit_model::i18n::ReportText::display_only("CANARY_TS_SOURCE_REASON")),
        title: culprit_model::message!("view.task_space.title").into(),
        summary: culprit_model::i18n::ReportText::display_only("CANARY_TS_SUMMARY CANARY_TS_TITLE"),
        limitations: vec![culprit_model::i18n::ReportText::display_only("CANARY_TS_LIMITATION")],
        entries: vec![TaskSpaceExplanation {
            observation_key: "canary-ts-obs-key".into(),
            task: serde_json::from_value(json!({
                "session_id": "canary_ts_session",
                "request_id": "canary_ts_request",
                "execution_context_id": "canary_ts_ecid"
            }))
            .unwrap(),
            activity: TaskAllocationActivity::UserObjects,
            current_request: Some(TaskSpaceCurrentRequest {
                request: ActivityKey {
                    session: NativeActivityIdentity {
                        id: "canary-ts-act-sess".into(),
                        generation: "canary-ts-act-gen".into(),
                    },
                    request: Some(NativeActivityIdentity {
                        id: "canary-ts-act-req".into(),
                        generation: "canary-ts-act-req-gen".into(),
                    }),
                    transaction: None,
                },
                observed_from: "2026-10-01T10:00:00Z".into(),
                observed_until: "2026-10-01T10:01:00Z".into(),
                statement: DefinitionPayload::from_redacted_text("SELECT 'CANARY_TS_STMT'".into()),
                client: None,
            }),
            title: culprit_model::i18n::ReportText::display_only("CANARY_TS_ENTRY_TITLE"),
            explanation: culprit_model::i18n::ReportText::display_only("CANARY_TS_ENTRY_EXPL"),
            investigation: culprit_model::i18n::ReportText::display_only("CANARY_TS_ENTRY_INV"),
            verify: culprit_model::i18n::ReportText::display_only("CANARY_TS_ENTRY_VERIFY"),
        }],
    })));

    // Nested page_waits canaries (task_address, resource.native, blocking contexts & owners).
    r.put_native_fixture(culprit_core::NativeDetail::PageWaits(Box::new(PageWaitReport {
        source_state: Some(SourceState::Collected),
        source_reason: Some(culprit_model::i18n::ReportText::display_only("CANARY_PW_SOURCE_REASON")),
        title: culprit_model::message!("view.page_waits.title").into(),
        summary: "CANARY_PW_SUMMARY CANARY_PW_TITLE".into(),
        recorded_incident: None,
        limitations: vec![culprit_model::i18n::ReportText::display_only("CANARY_PW_LIMITATION")],
        entries: vec![PageWaitExplanation {
            observation_key: "canary-pw-obs-key".into(),
            request_key: ActivityKey {
                session: NativeActivityIdentity {
                    id: "canary-pw-sess".into(),
                    generation: "canary-pw-sess-gen".into(),
                },
                request: None,
                transaction: Some("canary-pw-tx".into()),
            },
            task: Some(PageWaitTaskReference { task_address: "0xCANARY_TASK_ADDR".into(), execution_context_id: 2 }),
            resource: ObservedWaitResource {
                kind: WaitResourceKind::MemoryPage,
                native: NativeIdentity::new("canary-pw-resource-id").qualified("database", "canary-pw-resource-qual"),
            },
            recorded_request: None,
            blocking: PageWaitBlockingParticipation {
                basis: None,
                reported_owners: vec![
                    serde_json::from_value(json!({
                        "kind": "session",
                        "id": "canary-pw-owner-sess",
                        "generation": "canary-pw-owner-gen"
                    }))
                    .unwrap(),
                ],
                contexts: vec![PageWaitBlockingContext {
                    reference: PageWaitActivityReference {
                        activity: ActivityKey {
                            session: NativeActivityIdentity {
                                id: "canary-pw-ctx-sess".into(),
                                generation: "canary-pw-ctx-gen".into(),
                            },
                            request: None,
                            transaction: None,
                        },
                        statement: Some(
                            NativeIdentity::new("canary-pw-ctx-stmt").qualified("handle", "canary-pw-ctx-handle"),
                        ),
                        evidence: Some(evidence_ref("canary-pw-ctx-scope")),
                    },
                    scope: ActivityScopeBasis::RequestDatabase,
                    state: "CANARY_PW_CTX_STATE".into(),
                    command: Some("CANARY_PW_CTX_COMMAND".into()),
                }],
                context_count: 1,
                issues: vec![],
            },
            title: "CANARY_PW_ENTRY_TITLE".into(),
            explanation: culprit_model::i18n::ReportText::display_only("CANARY_PW_ENTRY_EXPL"),
            investigation: culprit_model::i18n::ReportText::display_only("CANARY_PW_ENTRY_INV"),
            verify: culprit_model::i18n::ReportText::display_only("CANARY_PW_ENTRY_VERIFY"),
        }],
    })));

    // Nested query_compilation canaries (source_reason, limitations, metrics, qualifiers, monitoring_template_id, unavailable_explanation, comparison).
    r.put_native_fixture(culprit_core::NativeDetail::QueryCompilation(Box::new(
        culprit_mssql_portable::reports::compilation::CompilationReport {
            source_state: Some(culprit_model::coverage::SourceState::Collected),
            source_reason: Some(culprit_model::i18n::ReportText::display_only("CANARY_QC_SOURCE_REASON")),
            title: culprit_model::message!("view.compilation.title").into(),
            summary: "CANARY_QC_SUMMARY CANARY_QC_TITLE".into(),
            limitations: serde_json::from_value(json!(["CANARY_QC_LIMITATION"])).unwrap(),
            entries: serde_json::from_value(json!([{
                "observation_key": "canary-qc-obs-key",
                "identity": NativeQueryIdentity {
                    query_id: "canary-qc-query-id".into(),
                    qualifiers: BTreeMap::from([("db".into(), "canary-qc-qualifier".into())]),
                },
                "title": "CANARY_QC_ENTRY_TITLE",
                "explanation": "CANARY_QC_ENTRY_EXPL",
                "metrics": [Metric::text("CANARY_QC_METRIC_LABEL", "CANARY_QC_METRIC_TEXT")],
                "investigation": "CANARY_QC_ENTRY_INV",
                "verify": "CANARY_QC_ENTRY_VERIFY",
                "statement": {
                    "binding": "matched",
                    "definition": evidence_ref("canary-qc-def-scope"),
                    "origin": "application",
                    "monitoring_template_id": "canary-qc-template-id",
                    "preview": "SELECT * FROM secrets WHERE token = 'CANARY_QC_PREVIEW_SQL'",
                    "preview_truncated": false,
                    "unavailable": null,
                    "unavailable_explanation": "CANARY_QC_UNAVAIL_EXPL",
                    "explanation": "CANARY_QC_STMT_EXPL"
                }
            }]))
            .unwrap(),
            definition_read: None,
            comparison: serde_json::from_value(json!({
                "baseline": null,
                "observed_from": null,
                "observed_until": null,
                "missing_before": 0,
                "missing_after": 0,
                "issues": [],
                "title": "CANARY_QC_CMP_TITLE",
                "summary": "CANARY_QC_CMP_SUMMARY",
                "limitations": [],
                "entries": []
            }))
            .unwrap(),
        },
    )));

    // Nested page_server_reads canaries (RuntimeFragment drop, native_plan, native_fragment, metrics, limitations, unavailable_explanation).
    r.put_native_fixture(culprit_core::NativeDetail::PageServerReads(Box::new(
        culprit_core::page_server_read_report::PageServerReadReport {
            source: "canary-psr-source".into(),
            availability: serde_json::from_value(json!("available")).unwrap(),
            read_complete: true,
            selected_rows: Some(2),
            observed_rows: 2,
            presentation_limited: false,
            source_state: Some(culprit_model::coverage::SourceState::Collected),
            source_reason: Some(culprit_model::i18n::ReportText::display_only("CANARY_PSR_SOURCE_REASON")),
            title: culprit_model::message!("view.page_server_reads.title").into(),
            summary: "CANARY_PSR_SUMMARY CANARY_PSR_TITLE".into(),
            limitations: serde_json::from_value(json!(["CANARY_PSR_LIMITATION"])).unwrap(),
            entries: serde_json::from_value(json!([
                {
                    "identity": {
                        "kind": "runtime-fragment",
                        "reference": {
                            "kind": "diagnostic",
                            "reference": {
                                "capture": { "observation_id": "canary-psr-frag-obs", "revision": null },
                                "manifest_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                                "source_scope_id": "canary-psr-frag-scope",
                                "stream": "query-runtime",
                                "native_key": {
                                    "kind": "runtime",
                                    "data": { "id": "canary-psr-frag-key", "qualifiers": {} }
                                },
                                "batch_id": "batch-1",
                                "record_id": "rec-1",
                                "payload_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                                "representation_version": 1,
                                "row_ordinal": 0
                            }
                        },
                        "native": {
                            "native": { "id": "canary-psr-frag-native", "qualifiers": {} },
                            "references": { "query": null, "plan": null },
                            "cohort": null
                        }
                    },
                    "executions": "5",
                    "explanation": {
                        "availability": "available",
                        "title": "CANARY_PSR_FRAG_TITLE",
                        "summary": "CANARY_PSR_FRAG_SUMMARY",
                        "metrics": [],
                        "limitations": [],
                        "investigate": "x",
                        "verify": "y"
                    },
                    "statement": null
                },
                {
                    "identity": {
                        "kind": "recorded-plan",
                        "query_label": "canary-psr-qlabel",
                        "plan_label": "canary-psr-plabel",
                        "native_plan": {
                            "plan_id": "canary-psr-plan-id",
                            "query": { "query_id": "canary-psr-qid", "qualifiers": { "db": "canary-psr-qqual" } },
                            "qualifiers": { "env": "canary-psr-pqual" }
                        },
                        "native_fragment": { "id": "canary-psr-nfrag-id", "qualifiers": { "k": "canary-psr-nfrag-q" } },
                        "native_fragments": "canary-psr-nfrags",
                        "execution_type": "CANARY_PSR_EXEC_TYPE"
                    },
                    "executions": "CANARY_PSR_EXECUTIONS",
                    "explanation": {
                        "availability": "available",
                        "title": "CANARY_PSR_ENTRY_TITLE",
                        "summary": "CANARY_PSR_ENTRY_SUMMARY",
                        "metrics": [Metric::text("CANARY_PSR_METRIC_LABEL", "CANARY_PSR_METRIC_TEXT")],
                        "limitations": ["CANARY_PSR_ENTRY_LIMIT"],
                        "investigate": "CANARY_PSR_ENTRY_INV",
                        "verify": "CANARY_PSR_ENTRY_VERIFY"
                    },
                    "statement": {
                        "binding": "matched",
                        "definition": evidence_ref("canary-psr-def-scope"),
                        "origin": "application",
                        "monitoring_template_id": "canary-psr-template-id",
                        "preview": "SELECT 'CANARY_PSR_PREVIEW_SQL'",
                        "preview_truncated": false,
                        "unavailable": null,
                        "unavailable_explanation": "CANARY_PSR_UNAVAIL_EXPL",
                        "explanation": "CANARY_PSR_STMT_EXPL"
                    }
                }
            ]))
            .unwrap(),
            runtime_read: None,
            reference_coverage: None,
            definition_read: None,
        },
    )));

    let roster = culprit_portable_roster::builtin_roster();
    let admitted = culprit_workspace::resolve_report(&r, &roster).unwrap();
    for (id, title) in [
        ("task_space", "CANARY_TS_TITLE"),
        ("page_waits", "CANARY_PW_TITLE"),
        ("query_compilation", "CANARY_QC_TITLE"),
        ("page_server_reads", "CANARY_PSR_TITLE"),
    ] {
        assert_rejected_detail_title(&r, id, title);
    }
    let published = disclosure::report(&admitted).unwrap();
    // The shared scan has no evidence for the planted sections.
    for id in ["task_space", "page_waits", "query_compilation", "page_server_reads"] {
        assert!(published.sections.section(id).is_none(), "{id}");
    }

    let raw_json = serde_json::to_string(&published).unwrap();
    let cli_json = serde_json::to_string(&report_json(&published, None)).unwrap();
    let cli_md = markdown_report(&published);
    let cli_text = culprit_workspace::presentation::native::scan_text(&published.sections, true).join("\n");
    let export_opts = ExportOptions::default();
    let export_md = report_markdown_in(&admitted, &export_opts).unwrap();
    let export_html = report_html_in(&admitted, &export_opts).unwrap();

    // A shared copy makes its own summary, and leaves out the evidence behind a report.
    let withdrawn = [
        "canary_note_schema",
        "canary_note_table",
        "ix_canary_note_index",
        "canary_fk_schema",
        "canary_fk_table",
        "fk_canary_secret_ref",
        "canary_ddl_schema",
        "canary_ddl_table",
        "canary_ddl_database",
        "canary_usage_schema",
        "canary_usage_table",
        "ix_canary_usage",
        "canary-pw-owner-sess",
        "canary-pw-owner-gen",
        "canary-pw-ctx-scope",
        "canary-qc-def-scope",
        "canary-psr-frag-obs",
        "canary-psr-frag-scope",
        "canary-psr-frag-key",
        "canary-psr-frag-native",
        "canary-psr-qlabel",
        "canary-psr-plabel",
        "canary-psr-plan-id",
        "canary-psr-qid",
        "canary-psr-qqual",
        "canary-psr-pqual",
        "canary-psr-nfrag-id",
        "canary-psr-nfrag-q",
        "canary-psr-nfrags",
        "canary-psr-def-scope",
    ];
    let canaries = [
        "CANARY_QUERY_PARAM_SECRET",
        "CANARY_COMPILED_PLAN_PARAM",
        "CANARY_COL_DEFAULT_SECRET",
        "CANARY_INDEX_FILTER_SECRET",
        "secret_customer_db",
        "CANARY_HEADLINE_MSG",
        "secret_customer_table",
        "CANARY_TAKEAWAY_MSG",
        "CANARY_NO_WORKLOAD_MSG",
        "CANARY_COST_RUNS",
        "CANARY_COST_OVER",
        "CANARY_COST_TOTALS",
        "CANARY_COST_ACTIVITY_OVER",
        "CANARY_INDEX_NOTE_TEXT",
        "CANARY_INDEX_COUNTING_PERIOD",
        "CANARY_DDL_TEXT_SECRET",
        "CANARY_DDL_ITEM_SECRET",
        "CANARY_DDL_ITEM_NOTE",
        "CANARY_ASSESSMENT_REASON",
        "CANARY_TS_SOURCE_REASON",
        "CANARY_TS_TITLE",
        "CANARY_TS_SUMMARY",
        "CANARY_TS_LIMITATION",
        "CANARY_TS_STMT",
        "CANARY_TS_ENTRY_TITLE",
        "CANARY_TS_ENTRY_EXPL",
        "CANARY_TS_ENTRY_INV",
        "CANARY_TS_ENTRY_VERIFY",
        "CANARY_PW_SOURCE_REASON",
        "CANARY_PW_TITLE",
        "CANARY_PW_SUMMARY",
        "CANARY_PW_LIMITATION",
        "CANARY_PW_CTX_STATE",
        "CANARY_PW_CTX_COMMAND",
        "CANARY_PW_ENTRY_TITLE",
        "CANARY_PW_ENTRY_EXPL",
        "CANARY_PW_ENTRY_INV",
        "CANARY_PW_ENTRY_VERIFY",
        "CANARY_QC_SOURCE_REASON",
        "CANARY_QC_TITLE",
        "CANARY_QC_SUMMARY",
        "CANARY_QC_LIMITATION",
        "CANARY_QC_ENTRY_TITLE",
        "CANARY_QC_ENTRY_EXPL",
        "CANARY_QC_METRIC_LABEL",
        "CANARY_QC_METRIC_TEXT",
        "CANARY_QC_ENTRY_INV",
        "CANARY_QC_ENTRY_VERIFY",
        "CANARY_QC_PREVIEW_SQL",
        "CANARY_QC_UNAVAIL_EXPL",
        "CANARY_QC_STMT_EXPL",
        "CANARY_QC_CMP_TITLE",
        "CANARY_QC_CMP_SUMMARY",
        "CANARY_PSR_SOURCE_REASON",
        "CANARY_PSR_TITLE",
        "CANARY_PSR_SUMMARY",
        "CANARY_PSR_LIMITATION",
        "CANARY_PSR_FRAG_TITLE",
        "CANARY_PSR_EXEC_TYPE",
        "CANARY_PSR_EXECUTIONS",
        "CANARY_PSR_ENTRY_TITLE",
        "CANARY_PSR_ENTRY_SUMMARY",
        "CANARY_PSR_METRIC_LABEL",
        "CANARY_PSR_METRIC_TEXT",
        "CANARY_PSR_ENTRY_LIMIT",
        "CANARY_PSR_ENTRY_INV",
        "CANARY_PSR_ENTRY_VERIFY",
        "CANARY_PSR_PREVIEW_SQL",
        "CANARY_PSR_UNAVAIL_EXPL",
        "CANARY_PSR_STMT_EXPL",
    ];
    for (surface, body) in [
        ("report_json", &raw_json),
        ("cli_json", &cli_json),
        ("cli_md", &cli_md),
        ("cli_text", &cli_text),
        ("export_md", &export_md),
        ("export_html", &export_html),
    ] {
        let leaked: Vec<_> = canaries.iter().chain(&withdrawn).filter(|canary| body.contains(**canary)).collect();
        assert!(leaked.is_empty(), "{surface} holds {leaked:?}");
    }
}

#[test]
fn table_ddl_legacy_text_wire_input_is_refused_without_leaking_canary() {
    let legacy = r#"{"schema":"canary_ddl_schema","table":"canary_ddl_table","original":false,"text":"CREATE TABLE canary_ddl_schema.canary_ddl_table (code TEXT DEFAULT 'CANARY_DDL_TEXT_SECRET')","items":[]}"#;
    let err = serde_json::from_str::<culprit_model::catalog::TableDdl>(legacy)
        .expect_err("legacy TableDdl carrying `text` must be refused on the wire");
    let message = err.to_string();
    assert!(!message.contains("CANARY_DDL_TEXT_SECRET"), "error text leaked canary: {message}");
    assert!(!message.contains("canary_ddl_schema"), "error text leaked schema canary: {message}");
}

#[test]
fn cli_import_review_renders_not_imported_options_counts_and_skipped_notices_without_leaking_values() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("dataSources.xml");
    std::fs::write(
        &file,
        r#"<project>
          <data-source name="pg-review"><driver-ref>postgresql</driver-ref>
            <jdbc-url>jdbc:postgresql://orders.example/shop?connect_timeout=CANARY_TMO&amp;trustServerCertificate=CANARY_SPOOF&amp;bad%0aCANARY_NL=CANARY_UNSAFE_VAL</jdbc-url>
          </data-source>
          <data-source name="ms-krb"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://krb.database.windows.net;database=shop;Authentication=Kerberos</jdbc-url>
          </data-source>
          <data-source name="ms-hostile"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://hostile.database.windows.net;database=shop;Authentication=CANARY_RAW_SELECTOR</jdbc-url>
          </data-source>
        </project>"#,
    )
    .unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let scan = culprit_workspace::import::read_file(culprit_workspace::ImportSource::Datagrip, &file, &roster).unwrap();
    assert_eq!(scan.candidates.len(), 1);
    assert_eq!(scan.skipped.len(), 2);
    let rows: Vec<_> =
        scan.candidates.iter().map(|candidate| (candidate, roster.require(&candidate.engine).unwrap())).collect();
    let out = Out::plain(Format::Text, None);
    let rendered = out.format_imported_text(&rows, &[], &scan.skipped, true);
    assert!(rendered.contains("Options not imported:"), "{rendered}");
    assert!(rendered.contains("connect_timeout"), "{rendered}");
    assert!(rendered.contains("trustServerCertificate"), "{rendered}");
    assert!(rendered.contains("1 other option"), "{rendered}");
    assert!(rendered.contains("ms-krb"), "{rendered}");
    assert!(rendered.contains("Kerberos"), "{rendered}");
    assert!(rendered.contains("ms-hostile"), "{rendered}");
    for secret in ["CANARY_TMO", "CANARY_SPOOF", "CANARY_NL", "CANARY_UNSAFE_VAL", "CANARY_RAW_SELECTOR"] {
        assert!(!rendered.contains(secret), "CLI import review leaked `{secret}`: {rendered}");
    }
}

#[test]
fn a_shared_drift_names_its_databases_and_versions_and_hides_a_sentence_without_a_recipe() {
    use culprit_model::Environment;
    use culprit_model::reports::drift::{Drift, DriftItem, DriftKind, DriftPresence, DriftSide};

    let side = |conn: &str, db: &str, product: &str, version: &str| DriftSide {
        connection: conn.into(),
        environment: Environment::Staging,
        engine: culprit_portable_roster::engine_ids::MSSQL,
        product: product.into(),
        version: version.into(),
        database: db.into(),
        taken_at: "2026-10-11T12:00:00Z".into(),
        unread: Vec::new(),
    };
    let drift = Drift {
        a: side("primary", "canary_secret_db_a", "SQL Server 2022", "16.0.4295.3 (CANARY_BANNER_HOST_A)"),
        b: side("staging", "canary_secret_db_b", "SQL Server 2022", "16.0.4175.1"),
        summary: "POISONED_DRIFT_SUMMARY_CANARY".into(),
        items: vec![
            DriftItem {
                kind: DriftKind::Index,
                presence: DriftPresence::OnlyA,
                subject: "canary_secret_db_a.shop.orders.ix_orders_cust".into(),
                title: "raw title canary_secret_db_a".into(),
                a: Some("ix_orders_cust (customer_id)".into()),
                b: None,
                sql: Some(culprit_model::SuggestedSql::engine_statement("CREATE INDEX ix_orders_cust ON canary_secret_db_a.shop.orders (customer_id)")),
                sql_for: Some("staging".into()),
            },
            DriftItem {
                kind: DriftKind::Table,
                presence: DriftPresence::OnlyB,
                subject: "canary_secret_db_b.shop.orders".into(),
                title: "raw title canary_secret_db_b".into(),
                a: None,
                b: Some("100 rows, 1 index".into()),
                sql: None,
                sql_for: None,
            },
            DriftItem {
                kind: DriftKind::Table,
                presence: DriftPresence::OnlyA,
                subject: "orders'; DROP TABLE secret_non_ident_canary --".into(),
                title: "raw title".into(),
                a: None,
                b: None,
                sql: None,
                sql_for: None,
            },
            DriftItem {
                kind: DriftKind::Version,
                presence: DriftPresence::Different,
                subject: "version".into(),
                title: "primary runs SQL Server 2022 16.0.4295.3 (CANARY_BANNER_HOST_A) and staging runs SQL Server 2022 16.0.4175.1.".into(),
                a: Some("SQL Server 2022 16.0.4295.3 (CANARY_BANNER_HOST_A)".into()),
                b: Some("SQL Server 2022 16.0.4175.1".into()),
                sql: None,
                sql_for: None,
            },
        ],
    };

    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let projected = disclosure::drift(&drift, &roster).unwrap();
    let serialized = serde_json::to_string(&projected).unwrap();
    assert_eq!([projected.a.database.as_str(), &projected.b.database], ["canary_secret_db_a", "canary_secret_db_b"]);
    for canary in ["raw title", "POISONED_DRIFT_SUMMARY_CANARY", "secret_non_ident_canary"] {
        assert!(!serialized.contains(canary), "projected drift leaked `{canary}`: {serialized}");
    }

    assert_eq!(projected.items[0].subject, "canary_secret_db_a.shop.orders.ix_orders_cust");
    assert_eq!(projected.items[0].a.as_deref(), Some("ix_orders_cust (customer_id)"));
    assert_eq!(projected.items[1].subject, "canary_secret_db_b.shop.orders");
    assert_eq!(projected.items[3].a.as_deref(), Some("SQL Server 2022 16.0.4295.3 (CANARY_BANNER_HOST_A)"));
    assert_eq!(projected.items[3].b.as_deref(), Some("SQL Server 2022 16.0.4175.1"));
    assert!(projected.items.iter().all(|item| item.title.as_str() == "…"));
    assert_eq!(projected.summary.as_str(), "…");
}

#[test]
fn a_shared_drift_shows_what_each_side_has() {
    use culprit_model::Environment;
    use culprit_model::reports::drift::{Drift, DriftItem, DriftKind, DriftPresence, DriftSide};

    let side = |conn: &str, db: &str| DriftSide {
        connection: conn.into(),
        environment: Environment::Staging,
        engine: culprit_portable_roster::engine_ids::MSSQL,
        product: "SQL Server 2022".into(),
        version: "16.0.4295.3".into(),
        database: db.into(),
        taken_at: "2026-10-11T12:00:00Z".into(),
        unread: Vec::new(),
    };
    let drift = Drift {
        a: side("primary", "canary_col_db_a"),
        b: side("staging", "canary_col_db_b"),
        summary: "POISONED_SUMMARY".into(),
        items: vec![
            DriftItem {
                kind: DriftKind::Column,
                presence: DriftPresence::Different,
                subject: "canary_col_db_a.shop.orders.customer_id".into(),
                title: "raw column canary_col_db_a".into(),
                a: Some("varchar(255) NULL".into()),
                b: Some("bigint NOT NULL".into()),
                sql: None,
                sql_for: None,
            },
            DriftItem {
                kind: DriftKind::Setting,
                presence: DriftPresence::Different,
                subject: "work_mem".into(),
                title: "raw setting canary_setting_title".into(),
                a: Some("4MB".into()),
                b: Some("64MB".into()),
                sql: None,
                sql_for: None,
            },
            DriftItem {
                kind: DriftKind::Table,
                presence: DriftPresence::Different,
                subject: "shop.orders.fk_customer".into(),
                title: "raw key canary_key_title".into(),
                a: Some("(customer_id) -> shop.customers(id) ON DELETE CASCADE".into()),
                b: Some("disabled, 3 indexes and 1,200 rows".into()),
                sql: None,
                sql_for: None,
            },
        ],
    };

    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let projected = disclosure::drift(&drift, &roster).unwrap();
    let serialized = serde_json::to_string(&projected).unwrap();
    assert_eq!([projected.a.database.as_str(), &projected.b.database], ["canary_col_db_a", "canary_col_db_b"]);
    for canary in ["raw column", "canary_setting_title", "canary_key_title", "POISONED_SUMMARY"] {
        assert!(!serialized.contains(canary), "projected drift leaked `{canary}`: {serialized}");
    }
    let shown = |item: usize| {
        let DriftItem { subject, a, b, .. } = &projected.items[item];
        (subject.as_str(), a.as_deref().unwrap(), b.as_deref().unwrap())
    };
    assert_eq!(shown(0), ("canary_col_db_a.shop.orders.customer_id", "varchar(255) NULL", "bigint NOT NULL"));
    assert_eq!(shown(1), ("work_mem", "4MB", "64MB"));
    let key = "(customer_id) -> shop.customers(id) ON DELETE CASCADE";
    assert_eq!(shown(2), ("shop.orders.fk_customer", key, "disabled, 3 indexes and 1,200 rows"));
}

#[test]
fn cli_changes_json_shows_names_and_hides_values_and_untrusted_prose() {
    use culprit_core::ChangeEvent;
    use culprit_core::Changes;
    use culprit_model::changes::{Period, PeriodStats, PlanSwitch, QueryChange};
    use culprit_model::events::{EventAction, EventKind, EventLink, EventSource};
    use culprit_model::{LocalizedText, changes::ChangeStatus, identity::NativeIdentity, workload::TimelineSource};

    let mut event = ChangeEvent::new(
        EventKind::Index,
        EventSource::Mark,
        "canary_secret_subject",
        "2026-10-11T12:00:00Z",
        "CANARY_EVENT_TITLE secret_db.shop.orders",
    )
    .action(EventAction::Created)
    .table(culprit_model::events::EventTable::new("canary_db.shop", "canary_db.orders"))
    .object("canary_db.shop.ix_orders_secret")
    .detail("CANARY_EVENT_DETAIL");
    event.by = Some("canary_admin_login".into());
    event.title = LocalizedText::engine("CANARY_EVENT_TITLE");
    event.detail = Some(LocalizedText::engine("CANARY_EVENT_DETAIL"));

    let changes = Changes {
        connection: "prod".into(),
        engine: culprit_portable_roster::engine_ids::MSSQL,
        source: TimelineSource::IntervalHistory,
        population: Some(NativeIdentity::new("canary-pop-id").qualified("db", "canary_pop_db")),
        baseline: Period { start: "2026-10-11T06:00:00Z".into(), end: "2026-10-11T10:00:00Z".into() },
        recent: Period { start: "2026-10-11T10:00:00Z".into(), end: "2026-10-11T14:00:00Z".into() },
        baseline_total: PeriodStats::measured(100.0, 200.0),
        recent_total: PeriodStats::measured(100.0, 8000.0),
        workload: None,
        baseline_coverage: 1.0,
        recent_recorded: true,
        min_executions: 10.0,
        threshold: 1.5,
        summary: ReportText::display_only("CANARY_CHANGES_SUMMARY"),
        queries: vec![QueryChange {
            query_id: "q-42".into(),
            text: "SELECT * FROM shop.orders WHERE token = N'CANARY_CHANGES_SQL_SECRET'".into(),
            object_name: Some("canary_db.shop.usp_secret_orders".into()),
            status: ChangeStatus::Regressed,
            baseline: Some(PeriodStats::measured(100.0, 200.0)),
            recent: Some(PeriodStats::measured(100.0, 8000.0)),
            ratio: Some(40.0),
            impact_ms: 7800.0,
            recent_share: 1.0,
            plan_switch: Some(PlanSwitch {
                from: "plan-1".into(),
                to: "plan-2".into(),
                from_label: Some("CANARY_PLAN_FROM_LABEL".into()),
                to_label: Some("CANARY_PLAN_TO_LABEL".into()),
                at: Some("2026-10-11T11:00:00Z".into()),
                what: Some("CANARY_PLAN_SWITCH_WHAT".into()),
            }),
            same_plan: false,
            headline: ReportText::display_only("CANARY_QUERY_HEADLINE"),
            reason: Some(ReportText::display_only("CANARY_QUERY_REASON")),
            context: vec![EventLink {
                event: event.id.clone(),
                why: ReportText::display_only("CANARY_EVENT_LINK_WHY"),
                strong: true,
            }],
        }],
        unchanged: 3,
        notes: vec![ReportText::display_only("CANARY_CHANGES_NOTE")],
        periods_from_scans: Some(ReportText::display_only("CANARY_PERIODS_FROM_SCANS")),
        events: vec![event],
    };

    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let projected = diff::changes_json(&changes, &roster).unwrap();
    let serialized = serde_json::to_string(&projected).unwrap();
    let names = ["canary-pop-id", "canary_pop_db", "canary_secret_subject", "canary_admin_login", "ix_orders_secret"];
    assert_eq!(names.into_iter().filter(|name| !serialized.contains(name)).collect::<Vec<_>>(), [""; 0]);
    for canary in [
        "CANARY_CHANGES_SUMMARY",
        "CANARY_CHANGES_SQL_SECRET",
        "CANARY_PLAN_FROM_LABEL",
        "CANARY_PLAN_TO_LABEL",
        "CANARY_PLAN_SWITCH_WHAT",
        "CANARY_QUERY_HEADLINE",
        "CANARY_QUERY_REASON",
        "CANARY_EVENT_LINK_WHY",
        "CANARY_CHANGES_NOTE",
        "CANARY_PERIODS_FROM_SCANS",
        "CANARY_EVENT_TITLE",
        "CANARY_EVENT_DETAIL",
    ] {
        assert!(!serialized.contains(canary), "cli changes JSON leaked `{canary}`: {serialized}");
    }
    assert_eq!(projected["queries"][0]["query_id"], "q-42");
    assert_eq!(projected["queries"][0]["ratio"], 40.0);
    assert_eq!(projected["unchanged"], 3);
    assert_eq!(projected["queries"][0]["object_name"], "canary_db.shop.usp_secret_orders");

    let root = tempfile::tempdir().unwrap();
    let ws = saved_workspace(root.path());
    let shared = diff::changes_json(&changes, ws.roster()).unwrap();
    assert_eq!(shared["events"][0]["id"], changes.events[0].id);
    assert_eq!(shared["queries"][0]["context"][0]["event"], changes.events[0].id);

    let mut foreign = changes;
    foreign.engine = culprit_model::EngineId::from_static("unknown-engine");
    assert!(diff::changes_json(&foreign, &roster).is_err(), "unadmitted engine must fail closed");
}

#[test]
fn cli_query_progress_json_names_the_session_hides_the_statement_and_withholds_context() {
    use culprit_core::QueryProgress;

    let mut progress = QueryProgress::unobserved(
        "canary-sess-99",
        culprit_portable_roster::engine_ids::MSSQL,
        "2026-10-11T12:00:00Z".into(),
    );
    progress.running = Some(true);
    progress.elapsed_ms = Some(1250.0);
    progress.statement = Some("SELECT * FROM shop.orders WHERE api_key = N'CANARY_PROGRESS_SQL_SECRET'".into());
    progress.request_key = Some("canary-request-key-77".into());
    progress.note = Some("CANARY_PROGRESS_NOTE".into());
    progress.page_server_reads = Some("9007199254740993".into());
    progress.page_server_reads_report = Some(Box::new(
        serde_json::from_value(json!({
            "availability": "available",
            "title": "CANARY_PSR_PROGRESS_TITLE",
            "summary": "CANARY_PSR_PROGRESS_SUMMARY",
            "metrics": [culprit_model::Metric::new("CANARY_PSR_METRIC_LABEL", 5.0, culprit_model::Unit::Count)],
            "limitations": ["CANARY_PSR_PROGRESS_LIMIT"],
            "investigate": "CANARY_PSR_PROGRESS_INV",
            "verify": "CANARY_PSR_PROGRESS_VERIFY"
        }))
        .unwrap(),
    ));
    progress.session_context = Some(Box::new(
        serde_json::from_value(json!({
            "source": "canary-ctx-source",
            "context": {
                "target": {
                    "scope": "database",
                    "identity": {
                        "engine": "mssql",
                        "database": "canary_ctx_db",
                        "location": { "kind": "unknown" },
                        "incarnation": null
                    }
                },
                "partition": { "kind": "target" },
                "observed_from": "2026-10-11T11:59:00Z",
                "observed_until": "2026-10-11T12:00:00Z",
                "database_writable": null
            },
            "observed_at": "2026-10-11T12:00:00Z",
            "session": "canary-sess-99",
            "database": "canary_ctx_db"
        }))
        .unwrap(),
    ));
    let mut portable = report()
        .snapshot
        .workload
        .unwrap()
        .queries
        .into_iter()
        .find_map(|q| q.plan)
        .expect("demo report has plan")
        .portable()
        .clone();
    portable.raw = Some("<ShowPlanXML>CANARY_RAW_PLAN_SECRET</ShowPlanXML>".into());
    portable.statement = Some("SELECT 1 WHERE token = N'CANARY_PLAN_STMT_SECRET'".into());
    portable.root.predicate = Some("secret_col = N'CANARY_PLAN_PRED_SECRET'".into());
    progress.plan = Some(culprit_portable_roster::BuiltinPlan::from_parts(portable, None).unwrap());

    let root = tempfile::tempdir().unwrap();
    let ws = saved_workspace(root.path());
    let next = views::query_progress_json(&progress, true, ws.roster()).unwrap();
    assert_eq!(next["session"], progress.session);
    assert_eq!(next["request_key"], *progress.request_key.as_ref().unwrap());
    assert!(next["plan"].is_null());

    let projected = views::query_progress_json(&progress, false, ws.roster()).unwrap();
    let serialized = serde_json::to_string(&projected).unwrap();
    for canary in [
        "CANARY_PROGRESS_SQL_SECRET",
        "CANARY_PROGRESS_NOTE",
        "CANARY_PSR_PROGRESS_TITLE",
        "CANARY_PSR_PROGRESS_SUMMARY",
        "CANARY_PSR_METRIC_LABEL",
        "CANARY_PSR_PROGRESS_LIMIT",
        "CANARY_PSR_PROGRESS_INV",
        "CANARY_PSR_PROGRESS_VERIFY",
        "canary-ctx-source",
        "canary_ctx_db",
        "CANARY_RAW_PLAN_SECRET",
        "CANARY_PLAN_STMT_SECRET",
        "CANARY_PLAN_PRED_SECRET",
    ] {
        assert!(!serialized.contains(canary), "cli query_progress JSON leaked `{canary}`: {serialized}");
    }
    assert_eq!(projected["elapsed_ms"], 1250.0);
    assert_eq!(projected["page_server_reads"], "9007199254740993");
    assert!(projected["session_context"].is_null());
    assert!(projected["current_work"].is_null());
    assert!(projected["current_work_report"].is_null());
    assert!(projected["plan"]["raw"].is_null());
    assert_eq!(projected["session"], "canary-sess-99");
    assert!(projected["request_key"].is_null(), "it covers the server's name of the statement");

    let mut foreign = progress;
    foreign.engine = culprit_model::EngineId::from_static("unknown-engine");
    assert!(views::query_progress_json(&foreign, false, ws.roster()).is_err(), "unadmitted engine must fail closed");
}

#[test]
fn cli_index_advice_json_links_to_its_findings_and_hides_values_and_untrusted_prose() {
    use culprit_model::reports::advice::{
        AdviceQuery, CandidateSource, CleanupKind, IndexAdvice, IndexCandidate, IndexCleanup, MergedRequest,
        TableAdvice, TableAdviceKind,
    };

    let advice = IndexAdvice {
        connection: "prod".into(),
        engine: Some(culprit_portable_roster::engine_ids::MSSQL),
        taken_at: "2026-10-11T12:00:00Z".into(),
        counters: "CANARY_COUNTERS_TEXT".into(),
        candidates: vec![IndexCandidate {
            schema: "canary_db.shop".into(),
            table: "orders".into(),
            keys: vec!["customer_id".into()],
            include: vec!["total".into()],
            source: CandidateSource::Optimizer,
            reason: "CANARY_CANDIDATE_REASON".into(),
            sql: Some(culprit_model::SuggestedSql::engine_statement(
                "CREATE INDEX [ix_orders] ON [shop].[orders] ([customer_id]) WHERE [note] = N'CANARY_DDL_SECRET'",
            )),
            filter: Some("[note] = N'CANARY_FILTER_SECRET'".into()),
            widens: Some("canary_db.ix_old".into()),
            queries: vec![AdviceQuery {
                id: "q-9".into(),
                text: "SELECT * FROM shop.orders WHERE note = N'CANARY_ADVICE_QUERY_SECRET'".into(),
                share: Some(0.25),
                runs_per_day: Some(1200.0),
            }],
            requests: vec![MergedRequest {
                equality: vec!["customer_id".into()],
                inequality: vec![],
                include: vec!["total".into()],
                lookups: 500.0,
                improvement: 80.0,
            }],
            db_time_share: Some(0.25),
            lookups: Some(500.0),
            estimated_improvement: Some(80.0),
            table_rows: Some(100_000.0),
            writes_per_day: Some(250.0),
            write_cost: Some("CANARY_WRITE_COST".into()),
            verify: vec!["CANARY_VERIFY_STEP".into()],
            finding_id: Some("missing-index:canary_secret_finding_target".into()),
        }],
        cleanups: vec![IndexCleanup {
            kind: CleanupKind::Unused,
            schema: "shop".into(),
            table: "orders".into(),
            index: "canary_db.ix_unused".into(),
            keys: vec!["status".into()],
            other: Some("canary_db.ix_other".into()),
            other_keys: vec!["status".into()],
            size_bytes: Some(4096.0),
            reads: Some(0.0),
            writes: Some(100.0),
            reason: "CANARY_CLEANUP_REASON".into(),
            sql: Some(culprit_model::SuggestedSql::engine_statement(
                "DROP INDEX [ix_unused] ON [shop].[orders] -- CANARY_CLEANUP_SQL",
            )),
            caveats: vec!["CANARY_CLEANUP_CAVEAT".into()],
            finding_id: Some("unused-index:canary_secret_cleanup_target".into()),
        }],
        tables: vec![TableAdvice {
            kind: TableAdviceKind::ScanHeavy,
            schema: "shop".into(),
            table: "orders".into(),
            reason: "CANARY_TABLE_REASON".into(),
            rows: Some(50_000.0),
            indexes: Some(2.0),
            writes_per_day: Some(100.0),
            full_scans_per_day: Some(400.0),
            rows_scanned_per_day: Some(20_000_000.0),
            forwarded_per_day: None,
            sql: Some(culprit_model::SuggestedSql::engine_statement(
                "SELECT 1 WHERE secret = N'CANARY_TABLE_SQL_SECRET'",
            )),
            queries: vec![AdviceQuery {
                id: "q-10".into(),
                text: "SELECT * FROM shop.orders WHERE secret = N'CANARY_TABLE_QUERY_SECRET'".into(),
                share: Some(0.1),
                runs_per_day: Some(50.0),
            }],
            finding_id: Some("over-indexed:canary_secret_table_target".into()),
        }],
        totals: Default::default(),
        rewrites: Vec::new(),
        notes: vec!["CANARY_ADVICE_NOTE".into()],
        unjudged: vec![],
    };

    let report = report();
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = culprit_workspace::resolve_report(&report, &roster).unwrap();
    let projected = views::index_advice_json(&advice, &admitted).unwrap();
    let serialized = serde_json::to_string(&projected).unwrap();
    for canary in [
        "CANARY_COUNTERS_TEXT",
        "canary_db",
        "CANARY_CANDIDATE_REASON",
        "CANARY_DDL_SECRET",
        "CANARY_FILTER_SECRET",
        "CANARY_ADVICE_QUERY_SECRET",
        "CANARY_WRITE_COST",
        "CANARY_VERIFY_STEP",
        "CANARY_CLEANUP_REASON",
        "CANARY_CLEANUP_SQL",
        "CANARY_CLEANUP_CAVEAT",
        "CANARY_TABLE_REASON",
        "CANARY_TABLE_SQL_SECRET",
        "CANARY_TABLE_QUERY_SECRET",
        "CANARY_ADVICE_NOTE",
    ] {
        assert!(!serialized.contains(canary), "cli index_advice JSON leaked `{canary}`: {serialized}");
    }
    assert_eq!(projected["candidates"][0]["db_time_share"], 0.25);
    assert_eq!(projected["candidates"][0]["schema"], culprit_model::REDACTED_PLACEHOLDER);
    assert_eq!(projected["candidates"][0]["table"], "orders");
    assert_eq!(projected["candidates"][0]["finding_id"], "missing-index:canary_secret_finding_target");
    assert_eq!(projected["cleanups"][0]["finding_id"], "unused-index:canary_secret_cleanup_target");
    assert_eq!(projected["tables"][0]["finding_id"], "over-indexed:canary_secret_table_target");
    assert_eq!(projected["cleanups"][0]["size_bytes"], 4096.0);

    let mut mismatched = advice.clone();
    mismatched.engine = Some(culprit_portable_roster::engine_ids::POSTGRES);
    assert!(views::index_advice_json(&mismatched, &admitted).is_err(), "another admitted engine cannot supply advice");

    let mut missing_engine = advice;
    missing_engine.engine = None;
    assert!(views::index_advice_json(&missing_engine, &admitted).is_err(), "missing engine must fail closed");
}
