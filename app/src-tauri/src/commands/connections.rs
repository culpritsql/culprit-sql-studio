//! Desktop connections capability; native work remains with the existing Workspace owner.
use super::operation_error::{DesktopAttempt, DesktopError, DesktopResult};
use super::workspace::{Ws, blocking_workspace};
use crate::requests;
use culprit_core::Result;
use culprit_core::Secret;
use culprit_workspace::SshConfig;
use culprit_workspace::{
    ConnectionInfo, ConnectionSettings, ImportCandidate, ImportRequest, ImportSource, NewConnection, ParsedConnection,
};
use tauri::State;
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};

pub(crate) struct ConnectionTests(requests::WindowRequests);
impl Default for ConnectionTests {
    fn default() -> Self {
        Self(requests::WindowRequests::serialized())
    }
}
#[tauri::command]
pub(crate) async fn connections(ws: Ws<'_>) -> Result<Vec<ConnectionInfo>> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.connections()).await
}
#[tauri::command]
pub(crate) fn parse_connection(
    ws: Ws<'_>,
    input: Secret,
    engine: Option<culprit_core::Engine>,
    ssh: Option<bool>,
) -> Result<ParsedConnection> {
    let parsed = if ssh.unwrap_or(false) {
        culprit_workspace::parse_connection_with_ssh(input.expose_secret(), engine)
    } else {
        culprit_workspace::parse_connection(input.expose_secret(), engine)
    }?;
    if let Some(id) = parsed.engine {
        ws.roster().require(&id)?;
    }
    Ok(parsed)
}
#[tauri::command]
pub(crate) async fn test_connection(
    ws: Ws<'_>,
    window: tauri::WebviewWindow,
    tests: State<'_, ConnectionTests>,
    input: NewConnection,
    request_id: String,
    asked_for: Option<bool>,
) -> DesktopResult<DesktopAttempt<culprit_core::ObservedProbeAttempt>> {
    let reject = DesktopError::for_call(asked_for);
    let observation = ws.begin_provider_read(culprit_core::ProviderReadKind::Probe).map_err(reject)?;
    let operation = observation.operation().map_err(reject)?;
    let result = tests.0.run(window.label(), &request_id, ws.test_connection(&input, operation)).await;
    Ok(DesktopAttempt::probe(culprit_workspace::project_probe_attempt(observation.finish_call(result)), asked_for))
}
#[tauri::command]
pub(crate) fn begin_connection_test(
    window: tauri::WebviewWindow,
    tests: State<'_, ConnectionTests>,
    request_id: String,
) -> Result<()> {
    tests.0.begin(window.label(), request_id)
}
#[tauri::command]
pub(crate) fn cancel_connection_test(
    window: tauri::WebviewWindow,
    tests: State<'_, ConnectionTests>,
    request_id: String,
) {
    tests.0.cancel(window.label(), &request_id);
}
#[tauri::command]
pub(crate) async fn test_ssh(
    ws: Ws<'_>,
    window: tauri::WebviewWindow,
    tests: State<'_, ConnectionTests>,
    name: String,
    ssh: Option<SshConfig>,
    request_id: String,
    asked_for: Option<bool>,
) -> DesktopResult<DesktopAttempt<culprit_core::ObservedProbeAttempt>> {
    let reject = DesktopError::for_call(asked_for);
    let observation = ws.begin_provider_read(culprit_core::ProviderReadKind::Probe).map_err(reject)?;
    let operation = observation.operation().map_err(reject)?;
    let result = tests.0.run(window.label(), &request_id, ws.test_ssh(&name, ssh, operation)).await;
    Ok(DesktopAttempt::probe(culprit_workspace::project_probe_attempt(observation.finish_call(result)), asked_for))
}
#[tauri::command]
pub(crate) async fn set_ssh(ws: Ws<'_>, name: String, ssh: Option<SshConfig>) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.set_ssh(&name, ssh)).await
}
#[tauri::command]
pub(crate) async fn add_connection(ws: Ws<'_>, input: NewConnection) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.add_connection(input)).await
}
#[tauri::command]
pub(crate) async fn remove_connection(app: tauri::AppHandle, ws: Ws<'_>, name: String) -> Result<()> {
    let removal = blocking_workspace(ws.inner().clone(), move |ws| ws.remove_connection(&name)).await?;
    if let Some(warning) = removal.warning {
        app.dialog().message(warning).kind(MessageDialogKind::Warning).show(|_| {});
    }
    removal.report_retirement
}
#[tauri::command]
pub(crate) async fn set_connection_settings(
    ws: Ws<'_>,
    name: String,
    settings: ConnectionSettings,
) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.set_connection_settings(&name, &settings)).await
}
#[tauri::command]
pub(crate) async fn test_connection_settings(
    ws: Ws<'_>,
    window: tauri::WebviewWindow,
    tests: State<'_, ConnectionTests>,
    name: String,
    settings: ConnectionSettings,
    request_id: String,
    asked_for: Option<bool>,
) -> DesktopResult<DesktopAttempt<culprit_core::ObservedProbeAttempt>> {
    let reject = DesktopError::for_call(asked_for);
    let observation = ws.begin_provider_read(culprit_core::ProviderReadKind::Probe).map_err(reject)?;
    let operation = observation.operation().map_err(reject)?;
    let result =
        tests.0.run(window.label(), &request_id, ws.test_connection_settings(&name, &settings, operation)).await;
    Ok(DesktopAttempt::probe(culprit_workspace::project_probe_attempt(observation.finish_call(result)), asked_for))
}
#[tauri::command]
pub(crate) async fn rename_connection(ws: Ws<'_>, old: String, new: String) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.rename_connection(&old, &new)).await
}
#[tauri::command]
pub(crate) async fn set_password(ws: Ws<'_>, name: String, password: Secret) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.set_password(&name, &password)).await
}
#[tauri::command]
pub(crate) async fn import_candidates(ws: Ws<'_>, source: Option<ImportSource>) -> Result<Vec<ImportCandidate>> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.preview_import_candidates(source)).await
}
#[tauri::command]
pub(crate) async fn import_connections(ws: Ws<'_>, items: Vec<ImportRequest>) -> Result<Vec<ConnectionInfo>> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.import_reviewed_connections(&items)).await
}
#[tauri::command]
pub(crate) async fn set_query_log(ws: Ws<'_>, name: String, path: Option<String>) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.set_query_log(&name, path.as_deref().map(std::path::Path::new)))
        .await
}
impl ConnectionTests {
    pub(crate) fn close(&self, window: &str) {
        self.0.close(window);
    }
}
