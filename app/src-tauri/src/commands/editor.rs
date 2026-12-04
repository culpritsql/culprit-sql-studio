//! Desktop editor capability; native work remains with the existing Workspace owner.
use super::operation_error::{DesktopError, DesktopResult};
use super::workspace::{Ws, blocking_workspace};
use crate::requests;
use culprit_core::{Result, ResultSet};
use tauri::State;

mod script;

pub(crate) struct PreviewRequests(requests::WindowRequests);
impl Default for PreviewRequests {
    fn default() -> Self {
        Self(requests::WindowRequests::serialized())
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EditorStatement {
    name: String,
    sql: String,
    limit: usize,
    approval: Option<String>,
    asked_for: Option<bool>,
}

#[tauri::command]
pub(crate) async fn prepare_run_approval(ws: Ws<'_>, name: String, statements: Vec<String>) -> Result<Option<String>> {
    blocking_workspace(ws.inner().clone(), move |ws| ask_about_run(ws, &name, &statements)).await
}

pub(super) fn ask_about_run(
    ws: &culprit_workspace::Workspace,
    name: &str,
    statements: &[String],
) -> Result<Option<String>> {
    ws.prepare_run_approval(name, statements)
}

#[tauri::command]
pub(crate) async fn run_sql(ws: Ws<'_>, statement: EditorStatement) -> DesktopResult<(ResultSet, Option<String>)> {
    run_read_or_statement(
        &ws,
        &statement.name,
        &statement.sql,
        statement.limit,
        statement.approval.as_deref(),
        statement.asked_for,
    )
    .await
}

pub(super) async fn run_read_or_statement(
    ws: &culprit_workspace::Workspace,
    name: &str,
    sql: &str,
    limit: usize,
    approval: Option<&str>,
    asked_for: Option<bool>,
) -> DesktopResult<(ResultSet, Option<String>)> {
    ws.run_editor_statement(name, sql, limit.min(10_000), approval).await.map_err(DesktopError::for_call(asked_for))
}
#[tauri::command]
pub(crate) fn begin_preview(
    window: tauri::WebviewWindow,
    requests: State<'_, PreviewRequests>,
    request_id: String,
) -> Result<()> {
    requests.0.begin(window.label(), request_id)
}
#[tauri::command]
pub(crate) fn cancel_preview(window: tauri::WebviewWindow, requests: State<'_, PreviewRequests>, request_id: String) {
    requests.0.cancel(window.label(), &request_id);
}
#[tauri::command]
pub(crate) async fn preview_table(
    ws: Ws<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, PreviewRequests>,
    request_id: String,
    name: String,
    options: culprit_core::TablePreviewOptions,
    asked_for: Option<bool>,
) -> DesktopResult<culprit_core::TablePreview> {
    requests
        .0
        .run(window.label(), &request_id, ws.preview_table(&name, &options))
        .await
        .map_err(DesktopError::for_call(asked_for))
}
/// Prepare editor text with the admitted grammar, without opening a connection.
#[tauri::command]
pub(crate) async fn prepare_editor_sql(
    ws: Ws<'_>,
    engine: culprit_core::EngineId,
    sql: String,
) -> Result<script::PreparedEditorSql> {
    blocking_workspace(ws.inner().clone(), move |ws| Ok(script::prepare(&sql, ws.roster().require(&engine)?))).await
}

/// Render the same bounded preview statement the workspace runs, without starting the read.
#[tauri::command]
pub(crate) fn render_preview_sql(
    ws: Ws<'_>,
    engine: culprit_core::EngineId,
    options: culprit_core::TablePreviewOptions,
) -> Result<String> {
    render_preview_in(ws.roster(), &engine, &options)
}

fn render_preview_in(
    roster: &culprit_core::Roster,
    engine: &culprit_core::EngineId,
    options: &culprit_core::TablePreviewOptions,
) -> Result<String> {
    culprit_core::sql::table_preview_sql_for_grammar(roster.require(engine)?.grammar(), options)
}

/// Every check Culprit can run, so the app can say what it looked at and found fine.
#[tauri::command]
pub(crate) fn checks(ws: Ws<'_>) -> Vec<culprit_core::CheckInfo> {
    ws.checks()
}
/// What a statement does, for the question asked before it changes data on production. Pure; no connection.
#[tauri::command]
pub(crate) fn check_statement(
    ws: Ws<'_>,
    engine: culprit_core::EngineId,
    sql: String,
) -> Result<culprit_core::sql::StatementCheck> {
    Ok(culprit_core::sql::check_for_grammar(&sql, ws.roster().require(&engine)?))
}
/// Lint migration or DDL SQL offline against the connection's latest saved snapshot (no database access).
#[tauri::command]
pub(crate) async fn lint_sql(ws: Ws<'_>, name: String, sql: String) -> Result<Vec<culprit_core::Finding>> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.lint_sql_for_connection(&name, &sql)).await
}
#[tauri::command]
pub(crate) async fn catalog(ws: Ws<'_>, name: String) -> Result<culprit_workspace::catalog::Catalog> {
    ws.catalog(&name).await
}
#[tauri::command]
pub(crate) async fn saved_queries(ws: Ws<'_>) -> Result<Vec<culprit_workspace::saved::SavedQuery>> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.saved_queries()).await
}
#[tauri::command]
pub(crate) async fn save_query(
    ws: Ws<'_>,
    query: culprit_workspace::saved::SaveQuery,
) -> Result<culprit_workspace::saved::SavedQuery> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.save_query(query)).await
}
#[tauri::command]
pub(crate) async fn delete_saved_query(ws: Ws<'_>, name: String) -> Result<()> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.delete_saved_query(&name)).await
}
#[tauri::command]
pub(crate) async fn saved_query_ran(ws: Ws<'_>, name: String) -> Result<()> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.saved_query_ran(&name)).await
}
impl PreviewRequests {
    pub(crate) fn close(&self, window: &str) {
        self.0.close(window);
    }
}

#[cfg(test)]
mod tests;
