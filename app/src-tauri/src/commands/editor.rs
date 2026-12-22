//! Desktop editor capability; native work remains with the existing Workspace owner.
use super::connections::SavedConnectionTarget;
use super::localization::AppLang;
use super::operation_error::{DesktopError, DesktopResult};
use super::workspace::{LocalizedWorkspace, Ws, blocking_workspace};
use crate::requests;
use culprit_model::{error::Result, interactive::ResultSet};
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
    target: SavedConnectionTarget,
    sql: String,
    limit: usize,
    approval: Option<String>,
    asked_for: Option<bool>,
}

#[tauri::command]
pub(crate) async fn prepare_run_approval(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    statements: Vec<String>,
) -> Result<Option<String>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ask_about_run(ws, &target, &statements)).await
}

pub(super) fn ask_about_run(
    ws: &culprit_workspace::Workspace,
    target: &SavedConnectionTarget,
    statements: &[String],
) -> Result<Option<String>> {
    ws.execution().prepare_run_approval(&target.select(&ws.connections())?, statements)
}

#[tauri::command]
pub(crate) async fn run_sql(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    statement: EditorStatement,
) -> DesktopResult<(ResultSet, Option<String>)> {
    lang.current()
        .run_async(run_read_or_statement(
            &ws,
            &statement.target,
            &statement.sql,
            statement.limit,
            statement.approval.as_deref(),
            statement.asked_for,
        ))
        .await
}

pub(super) async fn run_read_or_statement(
    ws: &culprit_workspace::Workspace,
    target: &SavedConnectionTarget,
    sql: &str,
    limit: usize,
    approval: Option<&str>,
    asked_for: Option<bool>,
) -> DesktopResult<(ResultSet, Option<String>)> {
    let reject = DesktopError::for_call(asked_for);
    let connections = ws.connections();
    let connection = target.select(&connections).map_err(reject)?;
    ws.execution().run_editor_statement(&connection, sql, limit.min(10_000), approval).await.map_err(reject)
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
    context: LocalizedWorkspace<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, PreviewRequests>,
    request_id: String,
    target: SavedConnectionTarget,
    options: culprit_model::sql::TablePreviewOptions,
    asked_for: Option<bool>,
) -> DesktopResult<culprit_model::sql::TablePreview> {
    let LocalizedWorkspace { ws, language } = context;
    let read = async { ws.execution().preview_table(&target.select(&ws.connections())?, &options).await };
    language
        .run_async(requests.0.run(window.label(), &request_id, read))
        .await
        .map_err(DesktopError::for_call(asked_for))
}
/// Prepare editor text with the admitted grammar, without opening a connection.
#[tauri::command]
pub(crate) async fn prepare_editor_sql(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    engine: culprit_model::EngineId,
    sql: String,
) -> Result<culprit_model::sql::PreparedEditorSql> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        Ok(script::prepare(&sql, ws.roster().require(&engine)?))
    })
    .await
}

/// Prepare a captured workload statement without opening the connection.
#[tauri::command]
pub(crate) async fn prepare_captured_query(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    engine: culprit_model::EngineId,
    text: String,
    parameters: Option<String>,
    compiled: Option<String>,
) -> Result<culprit_model::sql::CapturedEditorQuery> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        let engine = ws.roster().require(&engine)?;
        Ok(culprit_model::sql::prepare_captured_query(
            &engine.plan_policy(),
            &text,
            parameters.as_deref(),
            compiled.as_deref(),
        ))
    })
    .await
}

/// Render the same bounded preview statement the workspace runs, without starting the read.
#[tauri::command]
pub(crate) fn render_preview_sql(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    engine: culprit_model::EngineId,
    options: culprit_model::sql::TablePreviewOptions,
) -> Result<String> {
    lang.current().run(|| render_preview_in(ws.roster(), &engine, &options))
}

fn render_preview_in(
    roster: &culprit_model::Roster,
    engine: &culprit_model::EngineId,
    options: &culprit_model::sql::TablePreviewOptions,
) -> Result<String> {
    culprit_model::sql::table_preview_sql_for_grammar(roster.require(engine)?.grammar(), options)
}

/// Every check Culprit can run, so the app can say what it looked at and found fine.
#[tauri::command]
pub(crate) fn checks(ws: Ws<'_>, lang: AppLang<'_>) -> Vec<culprit_model::finding::CheckInfo> {
    lang.current().run(|| ws.checks())
}
/// What a statement does, for the question asked before it changes data on production. Pure; no connection.
#[tauri::command]
pub(crate) fn check_statement(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    engine: culprit_model::EngineId,
    sql: String,
) -> Result<culprit_model::sql::StatementCheck> {
    lang.current().run(|| Ok(culprit_model::sql::check_for_grammar(&sql, ws.roster().require(&engine)?)))
}
/// Lint migration or DDL SQL offline against the connection's latest saved snapshot (no database access).
#[tauri::command]
pub(crate) async fn lint_sql(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    sql: String,
) -> Result<culprit_model::PresentedJson> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        let Some((owner, findings)) = ws.lint_sql(&target.select(&ws.connections())?, &sql)? else {
            return super::presentation::granted(ws.roster(), &[] as &[culprit_core::Finding]);
        };
        ws.roster().admit_value(&findings)?;
        culprit_model::present_json_for_engine(&findings, owner, ws.roster(), culprit_model::AdviceDisclosure::Granted)
            .map(culprit_model::PresentedJson)
    })
    .await
}
#[tauri::command]
pub(crate) async fn catalog(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
) -> Result<culprit_workspace::catalog::Catalog> {
    lang.current().run_async(async { ws.execution().catalog(&target.select(&ws.connections())?).await }).await
}
#[tauri::command]
pub(crate) async fn saved_queries(ws: Ws<'_>, lang: AppLang<'_>) -> Result<Vec<culprit_workspace::saved::SavedQuery>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.queries().list()).await
}
#[tauri::command]
pub(crate) async fn save_query(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    query: culprit_workspace::saved::SaveQuery,
) -> Result<culprit_workspace::saved::SavedQuery> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.queries().put(query)).await
}
#[tauri::command]
pub(crate) async fn delete_saved_query(ws: Ws<'_>, lang: AppLang<'_>, name: String) -> Result<()> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.queries().delete(&name)).await
}
#[tauri::command]
pub(crate) async fn saved_query_ran(ws: Ws<'_>, lang: AppLang<'_>, name: String) -> Result<()> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.queries().touch(&name)).await
}
impl PreviewRequests {
    pub(crate) fn close(&self, window: &str) {
        self.0.close(window);
    }
}

#[cfg(test)]
mod tests;
