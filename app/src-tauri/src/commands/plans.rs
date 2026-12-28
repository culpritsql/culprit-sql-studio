//! Desktop plans capability; native work remains with the existing Workspace owner.
use super::connections::SavedConnectionTarget;
use super::localization::{AppLang, AppLanguage};
use super::operation_error::{DesktopError, DesktopResult};
use super::presentation::granted;
use super::workspace::{LocalizedWorkspace, Ws, blocking_workspace, blocking_workspace_with_language};
use culprit_model::PresentedJson;
#[cfg(test)]
use culprit_model::plan::WireDepth;
use culprit_model::plan::WireShape;
use culprit_model::{PlanPolicy, error::Result, interactive::ExplainMode};
use culprit_plans::PlanDiff;
use culprit_plans::{PlanReadError, PlanReadStep, PlanScope, PlanSource};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::export::{ExportFile, ExportFormat, ExportOptions};
use culprit_workspace::plan_io::{self, AnyNativePlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};
use culprit_workspace::presentation::disclosed::Disclosed;
use serde_json::value::RawValue;
use std::sync::Arc;

/// Plans round-trip through the desktop with rendered SQL. Treat returned insights and views as display only.
type ReturnedPlan = Box<RawValue>;

fn rebuild_pair(roster: &culprit_model::Roster, a: &RawValue, b: &RawValue) -> Result<[Plan; 2]> {
    plan_io::scope(roster).rebuild_returned_pair(WireShape::returned(a.get())?, WireShape::returned(b.get())?)
}

#[tauri::command]
pub(crate) async fn explain(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    sql: String,
    mode: ExplainMode,
    asked_for: Option<bool>,
) -> DesktopResult<PresentedJson> {
    lang.current()
        .run_async(async {
            let reject = DesktopError::for_call(asked_for);
            let connections = ws.connections();
            let connection = target.select(&connections).map_err(reject)?;
            let plan = ws.execution().explain(&connection, &sql, mode).await.map_err(reject)?;
            ws.plan_view(&plan).map_err(reject)?;
            granted(ws.roster(), &plan).map_err(reject)
        })
        .await
}
#[tauri::command]
pub(crate) async fn query_plan(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    query_id: String,
    plan_id: Option<String>,
    report_id: String,
    asked_for: Option<bool>,
) -> DesktopResult<PresentedJson> {
    let request = culprit_workspace::QueryPlanRequest {
        query_id: &query_id,
        plan_id: plan_id.as_deref(),
        report_id: Some(&report_id),
    };
    lang.current()
        .run_async(async {
            let reject = DesktopError::for_call(asked_for);
            let connections = ws.connections();
            let connection = target.select(&connections).map_err(reject)?;
            let plan = ws.execution().query_plan_for(&connection, request).await.map_err(reject)?;
            present_query_plan(&ws, plan).map_err(reject)
        })
        .await
}
/// The actual plan of a query's last run as the engine kept it; never runs the query.
#[tauri::command]
pub(crate) async fn last_actual_plan(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    query_id: String,
    plan_id: Option<String>,
    report_id: String,
    asked_for: Option<bool>,
) -> DesktopResult<PresentedJson> {
    let request = culprit_workspace::QueryPlanRequest {
        query_id: &query_id,
        plan_id: plan_id.as_deref(),
        report_id: Some(&report_id),
    };
    lang.current()
        .run_async(async {
            let reject = DesktopError::for_call(asked_for);
            let connections = ws.connections();
            let connection = target.select(&connections).map_err(reject)?;
            let plan = ws.execution().last_actual_plan_for(&connection, request).await.map_err(reject)?;
            present_query_plan(&ws, plan).map_err(reject)
        })
        .await
}
fn present_query_plan(
    ws: &culprit_workspace::Workspace,
    prepared: culprit_workspace::PreparedPlan,
) -> Result<PresentedJson> {
    let mut plan = prepared.into_plan();
    ws.plan_view(&plan)?;
    plan.edit_portable(|fields| {
        fields.raw = None;
        Ok(())
    })?;
    granted(ws.roster(), &plan)
}

/// How far along a session's running statement is (polled about once a second while visible).
#[tauri::command]
pub(crate) async fn query_progress(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    session: String,
    with_plan: bool,
) -> Result<PresentedJson> {
    lang.current()
        .run_async(async {
            let connections = ws.connections();
            let progress = ws.execution().query_progress(&target.select(&connections)?, &session, with_plan).await?;
            granted(ws.roster(), &progress)
        })
        .await
}
/// A plan pasted or opened in the Plans view (.sqlplan, EXPLAIN JSON or text, MySQL JSON or tree).
#[tauri::command]
pub(crate) async fn parse_plan(ws: Ws<'_>, lang: AppLang<'_>, text: String) -> Result<PresentedJson> {
    parse_plan_in(ws.inner().clone(), lang.inner().clone(), text, PLAN_REGISTRATIONS, |_, _| {}).await
}

async fn parse_plan_in(
    ws: Arc<culprit_workspace::Workspace>,
    lang: AppLanguage,
    text: String,
    installed: &'static [culprit_model::plan::PlanRegistration<AnyNativePlan, ExtendedEventsBatch>],
    observe: impl FnMut(PlanReadStep, &'static PlanPolicy) + Send + 'static,
) -> Result<PresentedJson> {
    blocking_workspace_with_language(
        ws,
        move || lang.current(),
        move |ws| {
            let plan = culprit_plans::read_plan_in(
                &text,
                PlanSource::Detect,
                true,
                PlanScope { registrations: installed, admission: Some(ws.roster()) },
                observe,
            )
            .map_err(PlanReadError::into_error)?;
            granted(ws.roster(), &plan)
        },
    )
    .await
}
/// Each recorded source supplies statistics for only its own plan side.
#[tauri::command]
pub(crate) async fn diff_plans(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    a: ReturnedPlan,
    b: ReturnedPlan,
    name_a: String,
    name_b: String,
    sources: Option<[Option<culprit_workspace::PlanComparisonSource>; 2]>,
) -> Result<PlanDiff> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        let [a, b] = rebuild_pair(ws.roster(), &a, &b)?;
        let [a, b] = plan_io::open_pair(&a, &b, ws.roster())?;
        let connections = ws.connections();
        let selected = culprit_workspace::SelectedComparisonSource::select_pair(
            &connections,
            sources.as_ref().map_or([None; 2], |c| c.each_ref().map(Option::as_ref)),
        )?;
        ws.diff_plans_in(a, &name_a, b, &name_b, selected.each_ref().map(Option::as_ref))
    })
    .await
}
#[tauri::command]
pub(crate) async fn export_plan(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    plan: ReturnedPlan,
    title: String,
    format: ExportFormat,
    options: ExportOptions,
) -> Result<Disclosed<ExportFile>> {
    let ws = ws.inner().clone();
    let lang = lang.inner().clone();
    blocking_workspace_with_language(
        ws,
        move || lang.current(),
        move |ws| {
            let scope = plan_io::scope(ws.roster());
            let plan = scope.rebuild_returned(WireShape::returned(plan.get())?)?;
            let plan = ws.plan_view(&plan)?;
            ws.export_plan_in(plan, &title, format, &options)
        },
    )
    .await
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExportDiffRequest {
    a: ReturnedPlan,
    b: ReturnedPlan,
    name_a: String,
    name_b: String,
    format: ExportFormat,
    options: ExportOptions,
    sources: Option<[Option<culprit_workspace::PlanComparisonSource>; 2]>,
}
#[tauri::command]
pub(crate) async fn export_diff(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    request: ExportDiffRequest,
) -> Result<Disclosed<ExportFile>> {
    let ExportDiffRequest { a, b, name_a, name_b, format, options, sources } = request;
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        let [a, b] = rebuild_pair(ws.roster(), &a, &b)?;
        let connections = ws.connections();
        let selected = culprit_workspace::SelectedComparisonSource::select_pair(
            &connections,
            sources.as_ref().map_or([None; 2], |c| c.each_ref().map(Option::as_ref)),
        )?;
        ws.export_diff_from_plans(
            (&a, &name_a),
            (&b, &name_b),
            selected.each_ref().map(Option::as_ref),
            format,
            &options,
        )
    })
    .await
}
#[tauri::command]
pub(crate) async fn export_query_plan(
    context: LocalizedWorkspace<'_>,
    target: SavedConnectionTarget,
    report_id: String,
    query_id: String,
    plan_id: Option<String>,
    format: ExportFormat,
    options: ExportOptions,
) -> Result<Disclosed<ExportFile>> {
    let LocalizedWorkspace { ws, language } = context;
    language
        .run_async(async {
            let connections = ws.connections();
            let connection = target.select(&connections)?;
            ws.export_query_plan_for(
                &connection,
                culprit_workspace::QueryPlanRequest {
                    query_id: &query_id,
                    plan_id: plan_id.as_deref(),
                    report_id: Some(&report_id),
                },
                format,
                &options,
            )
            .await
        })
        .await
}

#[cfg(test)]
mod tests;

#[cfg(test)]
fn returned_plan(plan: &Plan) -> ReturnedPlan {
    let presented = granted(&culprit_portable_roster::builtin_roster(), plan).unwrap();
    serde_json::from_value(presented.0).unwrap()
}

#[cfg(test)]
fn fixture_parse_plan(text: &str) -> std::result::Result<Plan, PlanReadError> {
    plan_io::read(text, &culprit_portable_roster::builtin_roster())
}

#[cfg(test)]
mod admission_tests {
    use culprit_portable_roster::BuiltinPlan as Plan;

    use super::*;
    use culprit_model::Roster;
    use culprit_workspace::Workspace;
    use tauri::Manager;

    const VALID: &str = r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#;
    const UNREADABLE: &str = r#"{"Plan":null}"#;
    const FILTERED_SCAN: &str = r#"[{"Plan":{
        "Node Type":"Seq Scan","Schema":"public","Relation Name":"orders",
        "Startup Cost":0.0,"Total Cost":420.5,"Plan Rows":500,"Plan Width":8,
        "Filter":"(status = 'open')","Rows Removed by Filter":20000,
        "Actual Rows":500,"Actual Loops":1,"Actual Total Time":12.5
    }}]"#;

    fn workspace(roster: Roster) -> Arc<Workspace> {
        let dir = std::env::temp_dir().join(format!("culprit-plan-admission-{}", std::process::id()));
        Arc::new(Workspace::open_in(dir, Arc::new(roster)))
    }

    #[tokio::test]
    async fn parse_keeps_the_codec_error_with_the_desktop_roster() {
        let app = tauri::test::mock_app();
        assert!(app.manage(AppLanguage::default()));
        assert!(app.manage(workspace(culprit_portable_roster::builtin_roster())));
        let error = parse_plan(app.state(), app.state(), UNREADABLE.into()).await.unwrap_err();
        let raw_error = fixture_parse_plan(UNREADABLE).unwrap_err().into_error();
        assert_eq!(error.code, raw_error.code);
        assert_eq!(error.message, raw_error.message);
        assert_eq!(error.hint, raw_error.hint);
    }

    #[tokio::test]
    async fn parse_refuses_an_excluded_owner_before_the_codec() {
        let ws = workspace(culprit_portable_roster::builtin_subset(&[]).unwrap());
        for document in [VALID, UNREADABLE] {
            let error =
                parse_plan_in(ws.clone(), AppLanguage::default(), document.into(), PLAN_REGISTRATIONS, |step, _| {
                    panic!("excluded plan reached {step:?}");
                })
                .await
                .unwrap_err();
            assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
            assert_eq!(error.message, "Can't tell which database engine this is");
            assert_eq!(error.hint.as_deref(), Some("postgres"));
        }
    }

    #[tokio::test]
    async fn parse_refuses_a_missing_parser_before_the_codec() {
        let error = parse_plan_in(
            workspace(culprit_portable_roster::builtin_roster()),
            AppLanguage::default(),
            UNREADABLE.into(),
            without_native_codecs(),
            |step, _| {
                panic!("plan with no parser reached {step:?}");
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::Unsupported);
        assert_eq!(error.message, "This JSON isn't a plan Culprit knows");
        assert_eq!(error.hint.as_deref(), Some("postgres"));
    }

    #[tokio::test]
    async fn comparison_and_export_keep_the_first_owner_refusal() {
        let app = tauri::test::mock_app();
        assert!(app.manage(AppLanguage::default()));
        assert!(app.manage(workspace(culprit_portable_roster::builtin_subset(&[]).unwrap())));
        let ws = || app.state::<Arc<Workspace>>();
        let lang = || app.state::<AppLanguage>();
        let a = fixture_parse_plan(VALID).unwrap();
        let b = fixture_parse_plan("QUERY PLAN\n`--SCAN orders").unwrap();
        assert_ne!(a.engine, b.engine);
        let expected = ws().roster().require(&a.engine).err().unwrap();

        let diff =
            diff_plans(ws(), lang(), returned_plan(&a), returned_plan(&b), "Before".into(), "After".into(), None)
                .await
                .unwrap_err();
        let compare_export = export_diff(
            ws(),
            lang(),
            ExportDiffRequest {
                a: returned_plan(&a),
                b: returned_plan(&b),
                name_a: "Before".into(),
                name_b: "After".into(),
                format: ExportFormat::Markdown,
                options: ExportOptions::default(),
                sources: None,
            },
        )
        .await
        .unwrap_err();
        let mut no_native = a;
        no_native
            .edit_portable(|plan| {
                plan.raw = None;
                Ok(())
            })
            .unwrap();
        let export = export_plan(
            ws(),
            lang(),
            returned_plan(&no_native),
            "Orders".into(),
            ExportFormat::Native,
            ExportOptions::default(),
        )
        .await
        .unwrap_err();
        for error in [diff, compare_export, export] {
            assert_eq!(error.code, expected.code);
            assert_eq!(error.message, expected.message);
            assert_eq!(error.hint, expected.hint);
        }
    }

    #[test]
    fn both_plan_operands_are_bounded_before_owner_lookup() {
        let roster = culprit_portable_roster::builtin_subset(&[]).unwrap();
        let first = returned_plan(&fixture_parse_plan(VALID).unwrap());
        let mut malformed = first.get().to_owned();
        assert_eq!(malformed.pop(), Some('}'));
        malformed.push_str(r#","view":"#);
        malformed.push_str(&"[".repeat(512));
        malformed.push_str("null");
        malformed.push_str(&"]".repeat(512));
        malformed.push('}');
        let expected = WireShape::structure(malformed.as_bytes(), WireDepth::Saved, false).err().unwrap();
        let second = serde_json::value::RawValue::from_string(malformed).unwrap();
        let actual = rebuild_pair(&roster, &first, &second).unwrap_err();
        assert_eq!(actual.code, expected.code);
        assert_eq!(actual.message, expected.message);
        assert_eq!(actual.hint, expected.hint);
    }

    #[tokio::test]
    async fn desktop_plan_round_trip_rebuilds_advice_and_view_from_the_admitted_facts() {
        let app = tauri::test::mock_app();
        assert!(app.manage(AppLanguage::default()));
        assert!(app.manage(workspace(culprit_portable_roster::builtin_roster())));
        let ws = || app.state::<Arc<Workspace>>();
        let lang = || app.state::<AppLanguage>();
        let original = parse_plan(ws(), lang(), FILTERED_SCAN.into()).await.unwrap().0;
        assert!(serde_json::from_value::<Plan>(original.clone()).is_err());
        // The desktop JSON file omits rendered, unrestricted advice. The saved reader regenerates it.
        let mut file = original.clone();
        let fields = file.as_object_mut().unwrap();
        fields.remove("view");
        fields.remove("insights");
        let reopened = parse_plan(ws(), lang(), serde_json::to_string_pretty(&file).unwrap()).await.unwrap().0;
        assert_eq!(reopened["insights"], original["insights"]);
        assert_eq!(reopened["view"], original["view"]);
        assert_eq!(reopened["raw"], original["raw"]);

        let mut reply = original.clone();
        let scan = reply["insights"]["items"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|insight| insight["rule"] == "scan-filter")
            .unwrap();
        assert!(scan["fix_sql"].as_str().unwrap().contains("public.orders"));
        scan["fix_sql"] = serde_json::json!("FORGED_SQL");
        reply["view"] = serde_json::json!({"note": "FORGED_VIEW"});
        let tampered: ReturnedPlan = serde_json::from_value(reply).unwrap();
        let pristine: ReturnedPlan = serde_json::from_value(original.clone()).unwrap();
        let [rebuilt, _] = rebuild_pair(ws().roster(), &tampered, &pristine).unwrap();
        let checked = granted(ws().roster(), &rebuilt).unwrap().0;
        assert_eq!(checked["insights"], original["insights"]);
        assert_eq!(checked["view"], original["view"]);

        let diff = diff_plans(ws(), lang(), pristine, tampered.clone(), "A".into(), "B".into(), None).await.unwrap();
        assert!(diff.same_shape);
        let exported = export_plan(
            ws(),
            lang(),
            tampered,
            "Orders".into(),
            ExportFormat::Markdown,
            ExportOptions::for_local_reader(),
        )
        .await
        .unwrap();
        assert!(!exported.contents.contains("FORGED_"));
    }

    #[test]
    fn saved_plan_reopening_respects_scan_context_and_withheld_sql() {
        use serde_json::{Value, json};

        fn scan_filter(plan: &Value) -> &Value {
            plan["insights"]["items"].as_array().unwrap().iter().find(|item| item["rule"] == "scan-filter").unwrap()
        }

        let roster = culprit_portable_roster::builtin_roster();
        let mut file = granted(&roster, &fixture_parse_plan(FILTERED_SCAN).unwrap()).unwrap().0;
        file.as_object_mut().unwrap().remove("view");
        let mut withheld = scan_filter(&file).clone();
        assert!(withheld["fix_sql"].is_string());
        withheld["fix_sql"] = Value::Null;
        withheld["severity"] = json!("low");
        let mut contextual = withheld.clone();
        contextual["scan_context"] = json!(true);
        let mut unknown = withheld.clone();
        unknown.as_object_mut().unwrap().remove("scan_context");
        for (restrictions, expected_context) in [
            (json!({"items": [], "note": null, "scan_context": true}), true),
            (json!({"items": [], "note": null}), true),
            (json!({"items": [contextual], "note": null, "scan_context": false}), true),
            (json!({"items": [unknown], "note": null, "scan_context": false}), true),
            (json!({"items": [withheld], "note": null, "scan_context": false}), false),
        ] {
            file["insights"] = restrictions;
            let reopened = fixture_parse_plan(&serde_json::to_string_pretty(&file).unwrap()).unwrap();
            let displayed = granted(&roster, &reopened).unwrap().0;
            let scan = scan_filter(&displayed);
            assert_eq!(scan["scan_context"], expected_context);
            assert_eq!(scan.get("fix_sql"), Some(&Value::Null));
            if !file["insights"]["items"].as_array().unwrap().is_empty() {
                assert_eq!(scan["severity"], "low");
            }
        }
    }

    /// Keep format recognition available in tests with all native decoders disabled.
    fn without_native_codecs() -> &'static [culprit_model::plan::PlanRegistration<AnyNativePlan, ExtendedEventsBatch>] {
        use culprit_model::plan::{CodecRegistration, PlanRegistration};
        use culprit_workspace::plan_io::{AnyNativePlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};
        type Registrations = [PlanRegistration<AnyNativePlan, ExtendedEventsBatch>];
        static DISABLED: std::sync::OnceLock<Box<Registrations>> = std::sync::OnceLock::new();
        DISABLED.get_or_init(|| {
            PLAN_REGISTRATIONS
                .iter()
                .map(|entry| {
                    let codecs = entry
                        .codecs
                        .iter()
                        .map(|codec| CodecRegistration { codec: None, ..*codec })
                        .collect::<Vec<_>>()
                        .into_boxed_slice();
                    PlanRegistration {
                        id: entry.id,
                        policy: entry.policy,
                        codecs: Box::leak(codecs),
                        deadlocks: &[],
                        events: &[],
                        hooks: None,
                    }
                })
                .collect()
        })
    }
}
