//! Desktop reports capability; native work remains with the existing Workspace owner.
use super::localization::AppLang;
use super::operation_error::{DesktopAttempt, DesktopError, DesktopResult};
use super::presentation;
use super::workspace::{Ws, blocking_workspace};
use culprit_core::Report;
use culprit_model::PresentedJson;
use culprit_model::reports::verification::Verification;
use culprit_model::{
    Roster,
    error::{Error, Result},
    snapshot_options::SnapshotOptions,
};
use culprit_workspace::export::{ExportFile, ExportFormat, ExportOptions};

/// The UI never shows raw plan XML/JSON, and on busy databases it is most of a report's size; keep it on disk only.
fn for_ui(mut report: Report) -> Result<Report> {
    // Workspace scan/read paths have already run the full analysis and plan presentation pipeline.
    // Replay evidence stays with the saved report; the UI only needs the prepared view and its provenance.
    report.evidence = None;
    if let Some(catalog) = &mut report.snapshot.runtime_populations {
        population_labels_for_ui(catalog);
    }
    if let Some(workload) = report.snapshot.workload.as_mut() {
        if let Some(catalog) = &mut workload.population_catalog {
            population_labels_for_ui(catalog);
        }
        for query in &mut workload.queries {
            let retained = query.plan_history.as_mut().and_then(|history| history.captured_plan.as_mut());
            for plan in query.plan.iter_mut().chain(retained) {
                plan.edit_portable(|plan| {
                    plan.raw = None;
                    Ok(())
                })?;
            }
        }
    }
    Ok(report)
}

fn present_report(roster: &Roster, report: Report) -> Result<PresentedJson> {
    let display = for_ui(report)?;
    presentation::for_report(roster, &display, &display)
}

/// Provider messages are rendered by the backend catalog; the app renders their resulting native labels as text.
fn population_labels_for_ui(catalog: &mut culprit_model::workload::RuntimePopulationCatalog) {
    for population in &mut catalog.populations {
        population.label = culprit_model::i18n::Message::Text { text: population.label.render() };
    }
}
/// The workload window the app asked for, in minutes, rejecting zero or above 90 days.
pub(crate) fn requested_window(window_minutes: Option<u32>) -> Result<Option<u32>> {
    culprit_workspace::window::validate_optional_minutes(window_minutes)
}
#[tauri::command]
pub(crate) async fn latest_report(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    window_minutes: Option<u32>,
    population: Option<culprit_model::identity::NativeIdentity>,
) -> Result<Option<PresentedJson>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        ws.reports()
            .latest(
                &name,
                culprit_workspace::ReportOptions {
                    window_minutes: requested_window(window_minutes)?,
                    population: population.as_ref(),
                },
            )?
            .map(|report| present_report(ws.roster(), report))
            .transpose()
    })
    .await
}
#[tauri::command]
pub(crate) async fn report_at(ws: Ws<'_>, lang: AppLang<'_>, name: String, report_id: String) -> Result<PresentedJson> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        present_report(ws.roster(), ws.reports().at(&name, &report_id)?)
    })
    .await
}
#[tauri::command]
pub(crate) async fn scan(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    window_minutes: Option<u32>,
    population: Option<culprit_model::identity::NativeIdentity>,
    asked_for: Option<bool>,
    retry: Option<culprit_workspace::ScanRecoveryRoute>,
) -> DesktopResult<DesktopAttempt> {
    lang.current().run_async(scan_report(&ws, &name, window_minutes, population, asked_for, retry.as_ref())).await
}

pub(super) async fn scan_report(
    ws: &culprit_workspace::Workspace,
    name: &str,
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
    let (attempt, route) = ws.observed_scan(name, &options, retry).await.map_err(DesktopError::for_call(asked_for))?;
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
pub(crate) async fn brief(ws: Ws<'_>, name: String, report_id: String, finding_id: String) -> Result<String> {
    blocking_workspace(ws.inner().clone(), culprit_model::i18n::LanguageContext::english(), move |ws| {
        let (report, index) = ws.reports().select_at(&name, &report_id, |report| {
            report
                .finding_index(&finding_id)
                .ok_or_else(|| Error::not_found(culprit_model::message!("engine.brief.no_finding", id = finding_id)))
        })?;
        let admitted = culprit_workspace::resolve_report(&report, ws.roster())?;
        culprit_core::analysis::agent_brief_in(&admitted, &report.findings[index])
    })
    .await
}
#[tauri::command]
pub(crate) async fn export_finding(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    report_id: String,
    finding_id: String,
    format: ExportFormat,
    options: ExportOptions,
) -> Result<ExportFile> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        ws.reports().export_finding(
            &name,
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
    name: String,
    report_id: String,
    ids: Vec<String>,
    asked_for: Option<bool>,
) -> DesktopResult<Verification> {
    lang.current()
        .run_async(
            ws.verify(&name, culprit_workspace::VerifyOptions { report_id: Some(&report_id), finding_ids: &ids }),
        )
        .await
        .map_err(DesktopError::for_call(asked_for))
}
#[tauri::command]
pub(crate) async fn drift(ws: Ws<'_>, lang: AppLang<'_>, a: String, b: String) -> Result<PresentedJson> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        presentation::granted(ws.roster(), &ws.reports().drift(&a, &b)?)
    })
    .await
}
/// The index advisor's plan for the displayed scan.
#[tauri::command]
pub(crate) async fn index_advice(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    report_id: String,
) -> Result<PresentedJson> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        presentation::granted(
            ws.roster(),
            &ws.reports().index_advice(&name, culprit_workspace::ReportTarget::Exact(&report_id))?,
        )
    })
    .await
}
/// The dashboard from the connection's latest report for the window; the app reads sessions itself, every few seconds.
#[tauri::command]
pub(crate) async fn dashboard(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    window_minutes: Option<u32>,
    report_id: Option<String>,
) -> Result<(PresentedJson, Option<String>)> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        let (dashboard, binding) = ws.execution().select_dashboard(
            &name,
            culprit_workspace::ReportTarget::displayed(report_id.as_deref(), requested_window(window_minutes)?),
        )?;
        Ok((presentation::granted(ws.roster(), &dashboard)?, binding))
    })
    .await
}
#[cfg(test)]
mod report_projection_tests {
    use super::*;
    use std::sync::Arc;
    use tauri::Manager;

    #[tokio::test]
    async fn dashboard_refuses_an_excluded_report_before_rendering() {
        let home = std::env::temp_dir().join(format!("culprit-dashboard-admission-{}", std::process::id()));
        let roster = Arc::new(culprit_portable_roster::builtin_subset(&[]).unwrap());
        let ws = Arc::new(culprit_workspace::Workspace::open_in(&home, roster));
        let fixture =
            std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json"));
        let report = culprit_workspace::reports::load(fixture).unwrap();
        culprit_workspace::reports::save(&ws.reports().directory("shop").unwrap(), &report).unwrap();
        let app = tauri::test::mock_app();
        assert!(app.manage(crate::commands::localization::AppLanguage::default()));
        assert!(app.manage(ws));
        let error = dashboard(app.state(), app.state(), "shop".into(), None, None).await.unwrap_err();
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
            assert!(present_report(&denied, report.clone()).is_err());
            let displayed = present_report(&roster, report).unwrap().0;
            assert_eq!(displayed["findings"][index]["fix"]["sql"], expected);
            assert!(displayed.get("evidence").is_none());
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

        let displayed = present_report(&roster, report).unwrap().0;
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
