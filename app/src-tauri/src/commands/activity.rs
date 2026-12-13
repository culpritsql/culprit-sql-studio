//! Desktop activity capability; native work remains with the existing Workspace owner.
use super::localization::AppLang;
use super::operation_error::{DesktopError, DesktopResult};
use super::presentation::granted;
use super::reports::requested_window;
use super::workspace::{Ws, blocking_workspace};
use culprit_core::{LiveState, SessionActionRequest};
use culprit_model::error::Result;
use culprit_protocol::SessionActionOutcome;

#[tauri::command]
pub(crate) async fn live(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    asked_for: Option<bool>,
) -> DesktopResult<LiveState> {
    lang.current().run_async(read_live(&ws, &name, asked_for)).await
}

pub(super) async fn read_live(
    ws: &culprit_workspace::Workspace,
    name: &str,
    asked_for: Option<bool>,
) -> DesktopResult<LiveState> {
    ws.execution()
        .live(name)
        .await
        .map(culprit_workspace::PreparedLive::into_live)
        .map_err(DesktopError::for_call(asked_for))
}
#[tauri::command]
pub(crate) async fn dashboard_live(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    report_id: String,
    binding: String,
) -> Result<culprit_model::PresentedJson> {
    lang.current()
        .run_async(async {
            let reply = ws.execution().dashboard_live(&name, &report_id, &binding).await?;
            dashboard_live_reply(ws.roster(), reply)
        })
        .await
}

fn dashboard_live_reply(
    roster: &culprit_model::Roster,
    reply: culprit_core::DashboardLive,
) -> Result<culprit_model::PresentedJson> {
    roster.admit_value(&reply)?;
    if let Some(live) = &reply.live {
        let expected = &reply.dashboard.engine;
        let targets = [
            live.activity_census.as_ref().map(|census| &census.source.target),
            live.session_census.as_ref().map(|census| &census.context.target),
        ];
        if targets.into_iter().flatten().any(|target| &target.engine() != expected) {
            return Err(culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source")));
        }
    }
    granted(roster, &reply)
}
/// Where the latest scan's database time went, by wait category with the queries behind each.
#[tauri::command]
pub(crate) async fn waits(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    window_minutes: Option<u32>,
    report_id: Option<String>,
) -> Result<Option<culprit_model::waits::WaitsReport>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        ws.reports().waits(
            &name,
            culprit_workspace::ReportTarget::displayed(report_id.as_deref(), requested_window(window_minutes)?),
        )
    })
    .await
}
/// What the server waits on right now, sampled for `seconds`.
#[tauri::command]
pub(crate) async fn wait_sample(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    seconds: u32,
    asked_for: Option<bool>,
) -> DesktopResult<culprit_core::WaitSample> {
    lang.current()
        .run_async(async {
            let reject = DesktopError::for_call(asked_for);
            let sample = ws.execution().wait_sample(&name, seconds).await.map_err(reject)?;
            ws.roster().require(&sample.engine).map_err(reject)?;
            Ok(sample)
        })
        .await
}
#[tauri::command]
pub(crate) async fn interrupt_session(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    request: SessionActionRequest,
    asked_for: Option<bool>,
) -> DesktopResult<SessionActionOutcome> {
    lang.current()
        .run_async(ws.execution().interrupt_session(&request))
        .await
        .map_err(DesktopError::for_call(asked_for))
}
/// Recent deadlocks on a connection, explained (pattern, statements, fixes).
#[tauri::command]
pub(crate) async fn deadlocks(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    since_hours: f64,
    asked_for: Option<bool>,
) -> DesktopResult<culprit_model::PresentedJson> {
    let since_hours =
        culprit_workspace::window::validate_since_hours(since_hours).map_err(DesktopError::for_call(asked_for))?;
    let reject = DesktopError::for_call(asked_for);
    lang.current()
        .run_async(async {
            let report = ws.execution().deadlocks(&name, since_hours).await.map_err(reject)?;
            granted(ws.roster(), &report).map_err(reject)
        })
        .await
}
/// Deadlocks in pasted or dropped text: SQL Server .xdl XML, InnoDB status, Postgres log lines. No connection needed.
#[tauri::command]
pub(crate) async fn parse_deadlock(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    text: String,
) -> Result<culprit_model::PresentedJson> {
    let ws = ws.inner().clone();
    let language = lang.current();
    ws.blocking()
        .run(move || {
            language.run(|| {
                let (deadlocks, policy) = culprit_workspace::plan_io::deadlocks_with_policy(&text, ws.roster())?;
                let presentation = culprit_model::AdvicePresentation::granted_for(*policy);
                culprit_model::present_json_value(&deadlocks, presentation).map(culprit_model::PresentedJson)
            })
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{DashboardLive, Report};

    #[test]
    fn live_dashboard_refuses_a_foreign_census_before_publication() {
        let report: Report = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/pg-demo.report.json"
        )))
        .unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let admitted = culprit_workspace::resolve_report(&report, &roster).unwrap();
        let dashboard = culprit_workspace::dashboard_report_in(&admitted).unwrap();
        let census = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/session-census.native.json"
        )))
        .unwrap();
        let live = LiveState {
            activity_census: Some(Box::new(census)),
            session_census: None,
            notes: vec![],
            taken_at: "2020-01-01T12:00:00Z".into(),
            sessions: vec![],
            waits: vec![],
            session_actions: vec![],
            session_actions_note: None,
            session_action_route: None,
            blocking: None,
        };
        let reply = DashboardLive { dashboard, live: Some(live), error: None };
        let excluded =
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let error = dashboard_live_reply(&excluded, reply.clone()).unwrap_err();
        assert_eq!(error.message, "Can't tell which database engine this is");
        assert_eq!(error.hint.as_deref(), Some("mssql"));
        let full = culprit_portable_roster::builtin_roster();
        let mismatched = dashboard_live_reply(&full, reply).unwrap_err();
        assert_eq!(mismatched.message, culprit_model::t!("collection.invalid_source"));
        assert!(mismatched.hint.is_none());
    }

    #[tokio::test]
    async fn desktop_deadlocks_rejects_out_of_range_and_non_finite_since_hours() {
        let dir = std::env::temp_dir().join(format!("culprit-tauri-deadlocks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws =
            culprit_workspace::Workspace::open_in(&dir, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        ws.connections()
            .add(culprit_workspace::NewConnection {
                name: "shop".into(),
                input: "postgres://reader@fixture.invalid/shop".into(),
                auth: Some(culprit_model::AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        for bad in [0.0, 0.001, -1.0, f64::NAN, f64::INFINITY, 2161.0] {
            let err = ws.execution().deadlocks("shop", bad).await.unwrap_err();
            assert_eq!(
                err.code,
                culprit_model::error::ErrorCode::InvalidInput,
                "desktop deadlocks since_hours={bad}: {err:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
