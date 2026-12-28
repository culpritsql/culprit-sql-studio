//! Desktop activity capability; native work remains with the existing Workspace owner.
use super::connections::SavedConnectionTarget;
use super::localization::AppLang;
use super::operation_error::{DesktopError, DesktopResult};
use super::presentation::granted;
use super::workspace::{Ws, blocking_workspace};
use culprit_core::LiveState;
use culprit_model::error::Result;
use culprit_model::waits::{WaitSample, WaitSampleCategory};
use culprit_protocol::SessionActionOutcome;
use culprit_protocol::SessionActionRequest;
use culprit_workspace::presentation::waits::wire::LiveSample;

#[tauri::command]
pub(crate) async fn live(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    asked_for: Option<bool>,
) -> DesktopResult<LiveState> {
    lang.current().run_async(read_live(&ws, &target, asked_for)).await
}

pub(super) async fn read_live(
    ws: &culprit_workspace::Workspace,
    target: &SavedConnectionTarget,
    asked_for: Option<bool>,
) -> DesktopResult<LiveState> {
    let reject = DesktopError::for_call(asked_for);
    let connections = ws.connections();
    let connection = target.select(&connections).map_err(reject)?;
    let execution = ws.execution();
    let read = match asked_for {
        Some(true) => execution.live_now(&connection).await,
        _ => execution.live(&connection).await,
    };
    read.map(culprit_workspace::PreparedLive::into_live).map_err(reject)
}
#[tauri::command]
pub(crate) async fn dashboard_live(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    report_id: String,
    binding: String,
) -> Result<culprit_model::PresentedJson> {
    lang.current()
        .run_async(async {
            let connections = ws.connections();
            let reply = ws.execution().dashboard_live_for(&target.select(&connections)?, &report_id, &binding).await?;
            dashboard_live_reply(ws.roster(), reply)
        })
        .await
}

fn dashboard_live_reply(
    roster: &culprit_model::Roster,
    reply: culprit_core::DashboardLive,
) -> Result<culprit_model::PresentedJson> {
    culprit_workspace::validate_dashboard_live(roster, &reply)?;
    granted(roster, &reply)
}
/// Where the displayed scan's database time went, by wait category with the queries behind each.
#[tauri::command]
pub(crate) async fn waits(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    report_id: String,
) -> Result<Option<culprit_model::waits::WaitsReport>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        target.report(ws)?.waits(culprit_workspace::ReportTarget::Exact(&report_id))
    })
    .await
}
/// What the server waits on right now, sampled for `seconds`.
#[tauri::command]
pub(crate) async fn wait_sample(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    seconds: u32,
    asked_for: Option<bool>,
) -> DesktopResult<WaitSample<WaitSampleCategory>> {
    lang.current()
        .run_async(async {
            let reject = DesktopError::for_call(asked_for);
            let connections = ws.connections();
            let connection = target.select(&connections).map_err(reject)?;
            let sample = ws.execution().wait_sample(&connection, seconds).await.map_err(reject)?;
            let engine = ws.roster().require(&sample.engine).map_err(reject)?;
            Ok(LiveSample::new(&sample, engine).map_err(reject)?.as_read())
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
        .run_async(async {
            let connections = ws.connections();
            let connection = connections.session_action(&request.route)?;
            ws.execution().interrupt_session(&connection, &request).await
        })
        .await
        .map_err(DesktopError::for_call(asked_for))
}
/// Recent deadlocks on a connection, explained (pattern, statements, fixes).
#[tauri::command]
pub(crate) async fn deadlocks(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    since_hours: f64,
    asked_for: Option<bool>,
) -> DesktopResult<culprit_model::PresentedJson> {
    let since_hours =
        culprit_workspace::window::validate_since_hours(since_hours).map_err(DesktopError::for_call(asked_for))?;
    let reject = DesktopError::for_call(asked_for);
    lang.current()
        .run_async(async {
            let connections = ws.connections();
            let connection = target.select(&connections).map_err(reject)?;
            let report = ws.execution().deadlocks(&connection, since_hours).await.map_err(reject)?;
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
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        let (deadlocks, policy) = culprit_workspace::plan_io::deadlocks_with_policy(&text, ws.roster())?;
        let presentation = culprit_model::AdvicePresentation::granted_for(*policy);
        culprit_model::present_json_value(&deadlocks, presentation).map(culprit_model::PresentedJson)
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
        let dashboard = culprit_workspace::dashboard_report_in(&admitted);
        let census = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/session-census.native.json"
        )))
        .unwrap();
        let live = LiveState {
            finished: Default::default(),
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
        let connections = ws.connections();
        let shop = connections.displayed("shop", &connections.get("shop").unwrap().preference_scope).unwrap();
        for bad in [0.0, 0.001, -1.0, f64::NAN, f64::INFINITY, 2161.0] {
            let err = ws.execution().deadlocks(&shop, bad).await.unwrap_err();
            assert_eq!(
                err.code,
                culprit_model::error::ErrorCode::InvalidInput,
                "desktop deadlocks since_hours={bad}: {err:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
