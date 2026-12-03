//! Desktop activity capability; native work remains with the existing Workspace owner.
use super::operation_error::{DesktopError, DesktopResult};
use super::reports::requested_window;
use super::workspace::{Ws, blocking_workspace};
use culprit_core::{LiveState, Result, SessionActionOutcome, SessionActionRequest};

#[tauri::command]
pub(crate) async fn live(ws: Ws<'_>, name: String, asked_for: Option<bool>) -> DesktopResult<LiveState> {
    read_live(&ws, &name, asked_for).await
}

pub(super) async fn read_live(
    ws: &culprit_workspace::Workspace,
    name: &str,
    asked_for: Option<bool>,
) -> DesktopResult<LiveState> {
    ws.live(name).await.map_err(DesktopError::for_call(asked_for))
}
#[tauri::command]
pub(crate) async fn dashboard_live(
    ws: Ws<'_>,
    name: String,
    dashboard: culprit_core::Dashboard,
) -> Result<culprit_core::DashboardLive> {
    let reply = ws.dashboard_live(&name, dashboard).await?;
    ws.roster().require(&reply.dashboard.engine)?;
    Ok(reply)
}
/// Where the latest scan's database time went, by wait category with the queries behind each.
#[tauri::command]
pub(crate) async fn waits(
    ws: Ws<'_>,
    name: String,
    window_minutes: Option<u32>,
    report_id: Option<String>,
) -> Result<Option<culprit_core::WaitsReport>> {
    blocking_workspace(ws.inner().clone(), move |ws| {
        ws.waits_for(&name, requested_window(window_minutes), report_id.as_deref())
    })
    .await
}
/// What the server waits on right now, sampled for `seconds`.
#[tauri::command]
pub(crate) async fn wait_sample(
    ws: Ws<'_>,
    name: String,
    seconds: u32,
    asked_for: Option<bool>,
) -> DesktopResult<culprit_core::WaitSample> {
    let reject = DesktopError::for_call(asked_for);
    let sample = ws.wait_sample(&name, seconds).await.map_err(reject)?;
    ws.roster().require(&sample.engine).map_err(reject)?;
    Ok(sample)
}
#[tauri::command]
pub(crate) async fn interrupt_session(
    ws: Ws<'_>,
    request: SessionActionRequest,
    asked_for: Option<bool>,
) -> DesktopResult<SessionActionOutcome> {
    ws.interrupt_session(&request).await.map_err(DesktopError::for_call(asked_for))
}
/// Recent deadlocks on a connection, explained (pattern, statements, fixes).
#[tauri::command]
pub(crate) async fn deadlocks(
    ws: Ws<'_>,
    name: String,
    since_hours: f64,
    asked_for: Option<bool>,
) -> DesktopResult<culprit_core::DeadlockReport> {
    ws.deadlocks(&name, since_hours).await.map_err(DesktopError::for_call(asked_for))
}
/// Deadlocks in pasted or dropped text: SQL Server .xdl XML, InnoDB status, Postgres log lines. No connection needed.
#[tauri::command]
pub(crate) async fn parse_deadlock(text: String) -> Result<Vec<culprit_core::Deadlock>> {
    culprit_workspace::run_blocking(move || culprit_plans::parse_deadlocks(&text)).await
}
