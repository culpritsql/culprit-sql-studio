//! Desktop reports capability; native work remains with the existing Workspace owner.
use super::connections::SavedConnectionTarget;
use super::localization::AppLang;
use super::operation_error::{DesktopAttempt, DesktopError, DesktopResult};
use super::presentation;
use super::workspace::{Ws, blocking_workspace};
use culprit_core::Report;
use culprit_model::PresentedJson;
use culprit_model::reports::verification::Verification;
use culprit_model::{
    error::{Error, Result},
    snapshot_options::SnapshotOptions,
};
use culprit_workspace::export::{ExportFile, ExportFormat, ExportOptions};
use culprit_workspace::presentation::disclosed::Disclosed;

/// The UI never shows raw plan XML/JSON, and on busy databases it is most of a report's size; keep it on disk only.
fn for_ui(report: Report) -> Result<Report> {
    culprit_workspace::report_for_ui(report)
}

/// The workload window the app asked for, in minutes, rejecting zero or above 90 days.
fn requested_window(window_minutes: Option<u32>) -> Result<Option<u32>> {
    culprit_workspace::window::validate_optional_minutes(window_minutes)
}

impl SavedConnectionTarget {
    fn read(
        &self,
        ws: &culprit_workspace::Workspace,
        selection: culprit_workspace::ReportTarget<'_>,
    ) -> Result<Option<PresentedJson>> {
        let connections = ws.connections();
        let connection = connections.displayed_target(&self.name, &self.preference_scope)?;
        ws.report_for_app(&connection, selection)
    }
}

#[tauri::command]
pub(crate) async fn latest_report(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    window_minutes: Option<u32>,
    population: Option<culprit_model::identity::NativeIdentity>,
) -> Result<Option<PresentedJson>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        let options = culprit_workspace::ReportOptions {
            window_minutes: requested_window(window_minutes)?,
            population: population.as_ref(),
        };
        target.read(ws, culprit_workspace::ReportTarget::Latest(options))
    })
    .await
}

#[tauri::command]
pub(crate) async fn report_at(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    report_id: String,
) -> Result<PresentedJson> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        target
            .read(ws, culprit_workspace::ReportTarget::Exact(&report_id))?
            .ok_or_else(|| Error::from(culprit_model::EngineRefusal::InvalidSource))
    })
    .await
}

#[tauri::command]
pub(crate) async fn scan(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    window_minutes: Option<u32>,
    population: Option<culprit_model::identity::NativeIdentity>,
    asked_for: Option<bool>,
    retry: Option<culprit_workspace::ScanRecoveryRoute>,
) -> DesktopResult<DesktopAttempt> {
    lang.current().run_async(scan_report(&ws, &target, window_minutes, population, asked_for, retry.as_ref())).await
}

pub(super) async fn scan_report(
    ws: &culprit_workspace::Workspace,
    target: &SavedConnectionTarget,
    window_minutes: Option<u32>,
    population: Option<culprit_model::identity::NativeIdentity>,
    asked_for: Option<bool>,
    retry: Option<&culprit_workspace::ScanRecoveryRoute>,
) -> DesktopResult<DesktopAttempt> {
    let defaults = SnapshotOptions::default();
    let window = requested_window(window_minutes)
        .map_err(DesktopError::for_call(asked_for))?
        .unwrap_or(defaults.window_in_minutes());
    let options = SnapshotOptions {
        workload_population: population,
        ..defaults.with_window_minutes(window).map_err(DesktopError::for_call(asked_for))?
    };
    let connections = ws.connections();
    let (attempt, route) = match connections.displayed_target(&target.name, &target.preference_scope) {
        Ok(connection) => {
            ws.observed_scan_for(&connection, &options, retry).await.map_err(DesktopError::for_call(asked_for))?
        }
        Err(error) => (ws.failed_scan_attempt(error).map_err(DesktopError::for_call(asked_for))?, retry.cloned()),
    };
    let attempt = match attempt {
        culprit_core::ObservedScanAttempt::Complete { report } => culprit_core::ObservedScanAttempt::Complete {
            report: Box::new(for_ui(*report).map_err(DesktopError::for_call(asked_for))?),
        },
        other => other,
    };
    DesktopAttempt::scan(attempt, asked_for, route, ws.roster()).map_err(DesktopError::for_call(asked_for))
}
#[tauri::command]
pub(crate) async fn scan_recovery_status(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    route: culprit_workspace::ScanRecoveryRoute,
) -> Result<culprit_workspace::ScanRecoveryStatus> {
    lang.current().run_async(ws.scan_recovery_status(&route)).await
}

#[tauri::command]
pub(crate) async fn acknowledge_scan_quiescence(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    original: culprit_workspace::SavedAdmissionTarget,
    observation_id: String,
    source_quiescent: bool,
) -> Result<()> {
    lang.current()
        .run_async(async {
            if !source_quiescent {
                return Err(Error::invalid(culprit_model::t!("outbox.cli.source_quiescent")));
            }
            ws.acknowledge_scan_quiescence(&original, &observation_id).await
        })
        .await
}

/// The brief a coding agent is given: in English whatever the app's language, report and all.
#[tauri::command]
pub(crate) async fn brief(
    ws: Ws<'_>,
    target: SavedConnectionTarget,
    report_id: String,
    finding_id: String,
) -> Result<String> {
    blocking_workspace(ws.inner().clone(), culprit_model::i18n::LanguageContext::english(), move |ws| {
        target.report(ws)?.finding_brief(&report_id, &finding_id)
    })
    .await
}
#[tauri::command]
pub(crate) async fn export_finding(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    report_id: String,
    finding_id: String,
    format: ExportFormat,
    options: ExportOptions,
) -> Result<Disclosed<ExportFile>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        target.report(ws)?.export_finding(
            culprit_workspace::ReportTarget::Exact(&report_id),
            &finding_id,
            format,
            &options,
        )
    })
    .await
}
#[tauri::command]
pub(crate) async fn verify_findings(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    report_id: String,
    ids: Vec<String>,
    asked_for: Option<bool>,
) -> DesktopResult<Verification> {
    lang.current()
        .run_async(async {
            let connections = ws.connections();
            let connection = connections.displayed_target(&target.name, &target.preference_scope)?;
            ws.verify_for(
                &connection,
                culprit_workspace::VerifyOptions { report_id: Some(&report_id), finding_ids: &ids },
            )
            .await
        })
        .await
        .map_err(DesktopError::for_call(asked_for))
}
#[tauri::command]
pub(crate) async fn drift(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    a: SavedConnectionTarget,
    b: SavedConnectionTarget,
) -> Result<PresentedJson> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        let connections = ws.connections();
        let drift = ws.drift(&a.select(&connections)?, &b.select(&connections)?)?;
        presentation::granted(ws.roster(), &drift)
    })
    .await
}
/// The index advisor's plan for the displayed scan.
#[tauri::command]
pub(crate) async fn index_advice(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    report_id: String,
) -> Result<PresentedJson> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        let advice = target.report(ws)?.index_advice(culprit_workspace::ReportTarget::Exact(&report_id))?;
        presentation::granted(ws.roster(), &advice)
    })
    .await
}
/// Read the displayed report. Live sessions are refreshed separately through the returned binding.
#[tauri::command]
pub(crate) async fn dashboard(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    report_id: String,
) -> Result<(PresentedJson, Option<String>)> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        let connections = ws.connections();
        let (dashboard, binding) = ws
            .execution()
            .select_dashboard_for(&target.select(&connections)?, culprit_workspace::ReportTarget::Exact(&report_id))?;
        Ok((presentation::granted(ws.roster(), &dashboard)?, binding))
    })
    .await
}
#[cfg(test)]
#[path = "../../../../tests/support/shared_copy.rs"]
mod shared_copy;

#[cfg(test)]
mod report_projection_tests {
    use super::*;
    use crate::commands::{activity, connections, localization::AppLanguage, plans, reports};
    use culprit_workspace::{NewConnection, Workspace};
    use std::path::Path;
    use std::sync::Arc;
    use tauri::Manager;

    fn saved_dashboard(home: &Path) -> (Workspace, String) {
        let ws = Workspace::create_in(
            home,
            Arc::new(culprit_portable_roster::builtin_roster()),
            Arc::new(culprit_workspace::secrets::Memory::default()),
        )
        .unwrap();
        ws.connections()
            .add(NewConnection {
                name: "shop".into(),
                input: "mssql://reader@replay.invalid/culprit_demo".into(),
                ..Default::default()
            })
            .unwrap();
        let fixture = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json"));
        let mut report = culprit_workspace::reports::load(fixture).unwrap();
        report.snapshot.connection = "shop".into();
        culprit_workspace::reports::save_for_connection(&ws, "shop", &report).unwrap();
        (ws, report.snapshot.id)
    }

    #[test]
    fn desktop_requires_the_displayed_report_and_explicit_ssh_choice() {
        use tauri::test::{INVOKE_KEY, get_ipc_response, mock_builder, mock_context, noop_assets};

        let home = std::env::temp_dir().join(format!("culprit-required-arguments-{}", std::process::id()));
        let app = mock_builder()
            .manage(AppLanguage::default())
            .manage(Arc::new(Workspace::open_in(home, Arc::new(culprit_portable_roster::builtin_roster()))))
            .invoke_handler(tauri::generate_handler![
                reports::dashboard,
                reports::brief,
                reports::export_finding,
                reports::index_advice,
                activity::dashboard_live,
                activity::waits,
                plans::query_plan,
                plans::last_actual_plan,
                plans::export_query_plan,
                connections::parse_connection,
            ])
            .build(mock_context(noop_assets()))
            .unwrap();
        let window = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();
        let origin = if cfg!(windows) { "http://tauri.localhost" } else { "tauri://localhost" };
        for (command, key) in [
            ("dashboard", "reportId"),
            ("waits", "reportId"),
            ("query_plan", "reportId"),
            ("last_actual_plan", "reportId"),
            ("parse_connection", "ssh"),
        ] {
            let args = serde_json::json!({
                "target": {"name": "shop", "preference_scope": "shown"},
                "windowMinutes": 60,
                "queryId": "q",
                "input": "db.invalid"
            });
            let error = get_ipc_response(
                &window,
                tauri::webview::InvokeRequest {
                    cmd: command.into(),
                    callback: tauri::ipc::CallbackFn(0),
                    error: tauri::ipc::CallbackFn(1),
                    url: origin.parse().unwrap(),
                    body: tauri::ipc::InvokeBody::Json(args),
                    headers: Default::default(),
                    invoke_key: INVOKE_KEY.to_owned(),
                },
            )
            .unwrap_err();
            assert!(error.as_str().is_some_and(|message| message.contains(key)), "{command} returned {error}");
        }
        for command in [
            "dashboard",
            "brief",
            "export_finding",
            "index_advice",
            "dashboard_live",
            "waits",
            "query_plan",
            "last_actual_plan",
            "export_query_plan",
        ] {
            let args = serde_json::json!({
                "name": "shop",
                "reportId": "20251120T000000Z",
                "queryId": "q",
                "findingId": "f",
                "binding": "b",
                "format": "markdown",
                "options": {}
            });
            let error = get_ipc_response(
                &window,
                tauri::webview::InvokeRequest {
                    cmd: command.into(),
                    callback: tauri::ipc::CallbackFn(0),
                    error: tauri::ipc::CallbackFn(1),
                    url: origin.parse().unwrap(),
                    body: tauri::ipc::InvokeBody::Json(args),
                    headers: Default::default(),
                    invoke_key: INVOKE_KEY.to_owned(),
                },
            )
            .unwrap_err();
            assert!(error.as_str().is_some_and(|message| message.contains("target")), "{command} returned {error}");
        }
    }

    #[tokio::test]
    async fn dashboard_and_waits_never_replace_a_missing_selection_with_the_latest_report() {
        let home = std::env::temp_dir().join(format!("culprit-dashboard-selection-{}", std::process::id()));
        let (ws, selected) = saved_dashboard(&home);
        let ws = Arc::new(ws);
        let target = || SavedConnectionTarget::shown(&ws, "shop");
        let app = tauri::test::mock_app();
        assert!(app.manage(AppLanguage::default()));
        assert!(app.manage(ws.clone()));
        let (board, binding) = dashboard(app.state(), app.state(), target(), selected.clone()).await.unwrap();
        assert_eq!(board.0["report_id"], selected);
        assert!(binding.is_some());
        assert!(activity::waits(app.state(), app.state(), target(), selected).await.unwrap().is_some());
        let missing = "20251120T000000Z".to_owned();
        assert!(dashboard(app.state(), app.state(), target(), missing.clone()).await.is_err());
        assert!(activity::waits(app.state(), app.state(), target(), missing).await.is_err());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[tokio::test]
    async fn dashboard_refuses_an_excluded_report_before_rendering() {
        let home = std::env::temp_dir().join(format!("culprit-dashboard-admission-{}", std::process::id()));
        let (full_ws, selected) = saved_dashboard(&home);
        let target = SavedConnectionTarget::shown(&full_ws, "shop");
        let roster = Arc::new(culprit_portable_roster::builtin_subset(&[]).unwrap());
        let app = tauri::test::mock_app();
        assert!(app.manage(AppLanguage::default()));
        assert!(app.manage(Arc::new(Workspace::open_in(&home, roster))));
        let error = dashboard(app.state(), app.state(), target, selected).await.unwrap_err();
        std::fs::remove_dir_all(&home).unwrap();
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert_eq!(error.message, "Can't tell which database engine this is");
        assert_eq!(error.hint.as_deref(), Some("mssql"));
    }

    #[test]
    fn ui_renders_population_messages_without_changing_native_selection_or_catalog_context() {
        use culprit_model::{
            identity::NativeIdentity,
            workload::{RuntimePopulation, RuntimePopulationCatalog},
        };
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.json");
        let mut report =
            culprit_workspace::reading::open_in(&path, &culprit_portable_roster::builtin_roster()).unwrap();
        let identity = NativeIdentity::new("17").qualified("native-context", "9007199254740993");
        let label = culprit_model::message!(
            "provider.mssql.query_store.population_group",
            group = "17",
            role = "source role <img>"
        );
        let rendered = label.render();
        let catalog = RuntimePopulationCatalog {
            membership: culprit_model::workload::RuntimePopulationMembership::NativeCatalog,
            source: "fixture.runtime".into(),
            partitioned: true,
            requires_selection: false,
            populations: vec![RuntimePopulation { identity: identity.clone(), label }],
        };
        report.snapshot.runtime_populations = Some(catalog.clone());
        let workload = report.snapshot.workload.as_mut().unwrap();
        workload.population = Some(identity.clone());
        workload.population_catalog = Some(catalog);
        report.snapshot.options.as_mut().unwrap().workload_population = Some(identity.clone());
        let ui = super::for_ui(report).unwrap();
        for catalog in [
            ui.snapshot.runtime_populations.as_ref().unwrap(),
            ui.snapshot.workload.as_ref().unwrap().population_catalog.as_ref().unwrap(),
        ] {
            let population = &catalog.populations[0];
            assert_eq!(population.identity, identity);
            assert_eq!(population.label, culprit_model::i18n::Message::Text { text: rendered.clone() });
        }
        assert_eq!(ui.snapshot.workload.as_ref().unwrap().population.as_ref(), Some(&identity));
        assert_eq!(ui.snapshot.options.as_ref().unwrap().workload_population.as_ref(), Some(&identity));
    }

    #[test]
    fn desktop_reports_render_the_admitted_owners_fix_sql_and_preserve_the_saved_representation() {
        let roster = culprit_portable_roster::builtin_roster();
        for fixture in ["mssql-demo.json", "postgres-demo.json"] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures").join(fixture);
            let report = culprit_workspace::reading::open_in(&path, &roster).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            let (index, sql) = report
                .findings
                .iter()
                .enumerate()
                .find_map(|(index, finding)| finding.fix.as_ref()?.sql.as_ref().map(|sql| (index, sql)))
                .expect("demo report has actionable SQL");
            let expected = culprit_model::AdvicePresentation::granted_for(owner).present_suggested(sql).unwrap();
            assert!(serde_json::to_value(sql).unwrap().is_object());

            let denied = culprit_portable_roster::builtin_subset(&[]).unwrap();
            assert!(culprit_workspace::present_report_for_app(&denied, report.clone()).is_err());
            let displayed = culprit_workspace::present_report_for_app(&roster, report).unwrap().0;
            assert_eq!(displayed["findings"][index]["fix"]["sql"], expected);
            assert!(displayed.get("evidence").is_none());
        }
    }

    /// SQL Server's handles are withheld in it. The app still shows which statement of the scan a finding is about.
    #[test]
    fn desktop_opens_a_shared_copy_and_finds_the_statements_that_it_names() {
        use super::shared_copy::{HANDLES, with_cached_statements};
        let roster = culprit_portable_roster::builtin_roster();
        let folder = std::env::temp_dir().join(format!("culprit-shared-copy-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let write = |name: &str, content: Vec<u8>| {
            let path = folder.join(name);
            std::fs::write(&path, content).unwrap();
            path
        };
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.json");
        let scan = serde_json::from_slice(&std::fs::read(fixture).unwrap()).unwrap();
        let scan = with_cached_statements(scan, HANDLES, "private-note", 40);
        let original = write("scan.json", serde_json::to_vec(&scan).unwrap());
        let original = culprit_workspace::reading::open_in(&original, &roster).unwrap();
        let admitted = culprit_workspace::resolve_report(&original, &roster).unwrap();
        let shared = culprit_workspace::presentation::disclosure::report(&admitted).unwrap();
        let shared = culprit_model::advice_sql::for_any_reader(|| serde_json::to_vec(&shared)).unwrap();
        let shared = write("copy.json", shared);
        let text = std::fs::read_to_string(&shared).unwrap();
        assert!(!text.contains("private-note") && HANDLES.all().iter().all(|handle| !text.contains(&handle[2..])));

        let opened = culprit_workspace::reading::open_in(&shared, &roster).unwrap();
        let shown = culprit_workspace::present_report_for_app(&roster, opened).unwrap().0;
        std::fs::remove_dir_all(&folder).unwrap();
        let facts =
            shown["snapshot"]["observations"].as_array().unwrap().iter().map(|row| &row["body"]["data"]["fact"]);
        let reads = facts.filter(|fact| fact["kind"] == "statement-grants").collect::<Vec<_>>();
        let [read] = reads[..] else { panic!("the scan has one read of the grants") };
        let rows = read["data"]["observations"].as_array().unwrap();
        let statements = rows.iter().map(|row| &row["context"]["identity"]).collect::<Vec<_>>();
        assert_eq!(statements[0]["sql_handle"], statements[1]["sql_handle"], "both plans are of one batch");
        assert_ne!(statements[0]["plan_handle"], statements[1]["plan_handle"]);
        let findings = shown["findings"].as_array().unwrap().iter();
        let named = findings.filter_map(|finding| finding["facts"].get("original_row")).collect::<Vec<_>>();
        assert_eq!(named.len(), 2);
        for named in named {
            let handle = &named["named_by"]["plan_handle"]["original"];
            assert_eq!(statements.iter().filter(|statement| statement["plan_handle"] == *handle).count(), 1);
        }
    }

    #[test]
    fn requested_window_enforces_the_shared_one_minute_to_ninety_day_bounds() {
        for (input, expected) in [
            (None, None),
            (Some(1), Some(1)),
            (Some(culprit_model::window::MAX_WINDOW_MINUTES), Some(culprit_model::window::MAX_WINDOW_MINUTES)),
        ] {
            assert_eq!(requested_window(input).unwrap(), expected, "input={input:?}");
        }
        for rejected in [Some(0), Some(culprit_model::window::MAX_WINDOW_MINUTES + 1), Some(u32::MAX)] {
            assert!(requested_window(rejected).is_err(), "input={rejected:?}");
        }
    }

    #[test]
    fn desktop_reports_keep_cached_plan_selection_and_views_without_either_native_text() {
        let roster = culprit_portable_roster::builtin_roster();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/yugabyte-demo.json");
        let report = culprit_workspace::reading::open_in(&path, &roster).unwrap();
        let query = &report.snapshot.queries()[0];
        let history = query.plan_history.as_ref().unwrap();
        let direct = query.plan.as_ref().unwrap();
        let retained = history.captured_plan.as_ref().unwrap();
        assert!(direct.raw.is_some() && retained.raw.is_some());
        assert!(direct.view.is_some() && retained.view.is_some());
        let retained_id = history.captured_plan_id.clone().unwrap();
        let retained_view = serde_json::to_value(&retained.view).unwrap();
        let direct_view = serde_json::to_value(&direct.view).unwrap();
        let provenance = serde_json::to_value(&report.provenance).unwrap();

        let displayed = culprit_workspace::present_report_for_app(&roster, report).unwrap().0;
        assert_eq!(displayed["provenance"], provenance);
        let query = &displayed["snapshot"]["workload"]["queries"][0];
        assert_eq!(query["plan"]["view"], direct_view);
        assert!(query["plan"]["raw"].is_null());
        let history = &query["plan_history"];
        assert_eq!(history["captured_plan_id"], retained_id);
        assert_eq!(history["captured_plan"]["view"], retained_view);
        assert!(history["captured_plan"]["raw"].is_null());
    }

    #[test]
    fn ui_omits_replay_copies_and_native_text_while_keeping_provenance_and_views() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.json");
        let mut report =
            culprit_workspace::reading::open_in(&path, &culprit_portable_roster::builtin_roster()).unwrap();
        let collected = report.analysis_input().clone();
        report.evidence.as_mut().unwrap().collected = Some(Box::new(collected));
        let provenance = serde_json::to_value(&report.provenance).unwrap();
        for plan in report.snapshot.workload.as_mut().unwrap().queries.iter_mut().filter_map(|q| q.plan.as_mut()) {
            plan.edit_portable(|plan_fields| {
                plan_fields.raw = Some("PRIVATE_NATIVE_PLAN".into());
                Ok(())
            })
            .unwrap();
        }
        let started = std::time::Instant::now();
        let stored_bytes = serde_json::to_vec(&report).unwrap().len();
        let stored_serialization = started.elapsed();
        let ui = super::for_ui(report).unwrap();
        assert!(ui.evidence.is_none());
        assert_eq!(serde_json::to_value(&ui.provenance).unwrap(), provenance);
        assert!(
            ui.snapshot.queries().iter().filter_map(|q| q.plan.as_ref()).all(|p| p.raw.is_none() && p.view.is_some())
        );
        let projection = serde_json::to_vec(&ui).unwrap();
        assert!(!String::from_utf8_lossy(&projection).contains("PRIVATE_NATIVE_PLAN"));
        assert!(projection.len() < stored_bytes);
        eprintln!(
            "report projection: {stored_bytes} stored bytes, {} UI bytes; stored serialization {stored_serialization:?}",
            projection.len()
        );
    }
}
