//! Desktop timeline capability; native work remains with the existing Workspace owner.
use super::connections::SavedConnectionTarget;
use super::localization::AppLang;
use super::workspace::{Ws, blocking_workspace};
use culprit_model::error::Result;

/// What changed between two periods on a connection (Query Store intervals, or Culprit's own scans).
#[tauri::command]
pub(crate) async fn changes(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    request: culprit_workspace::changes::ChangeRequest,
) -> Result<culprit_core::Changes> {
    lang.current()
        .run_async(async {
            let connections = ws.connections();
            let changes = ws.timeline().changes(&target.select(&connections)?, &request).await?;
            ws.roster().require(&changes.engine)?;
            Ok(changes)
        })
        .await
}
/// What changed around a connection over a period: marks, schema, settings, restarts and cloud throttling.
#[tauri::command]
pub(crate) async fn events(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    request: culprit_workspace::EventsRequest,
) -> Result<culprit_workspace::EventLog> {
    lang.current().run_async(async { ws.timeline().events(&target.select(&ws.connections())?, &request).await }).await
}
/// What the cloud measured for a connection's server and when it held the server back (through `aws` / `az`).
#[tauri::command]
pub(crate) async fn cloud(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    request: culprit_workspace::EventsRequest,
) -> Result<culprit_model::cloud::CloudSignals> {
    lang.current().run_async(async { ws.timeline().cloud(&target.select(&ws.connections())?, &request).await }).await
}
/// Put a moment (a deploy, a migration) on a connection's timeline.
#[tauri::command]
pub(crate) async fn mark(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    text: String,
    at: Option<String>,
) -> Result<culprit_workspace::Mark> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        ws.timeline().mark(&target.select(&ws.connections())?, &text, at.as_deref(), "app")
    })
    .await
}
#[tauri::command]
pub(crate) async fn unmark(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    id: String,
) -> Result<culprit_workspace::Mark> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        ws.timeline().unmark(&target.select(&ws.connections())?, &id)
    })
    .await
}
