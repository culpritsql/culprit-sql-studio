//! Desktop discovery capability; native work remains with the existing Workspace owner.
use super::localization::AppLang;
use super::workspace::{Ws, blocking_workspace};
use crate::requests;
use culprit_model::error::Result;
use culprit_workspace::{ConnectionInfo, ImportSelection};
use tauri::State;

#[derive(Default)]
pub(crate) struct DiscoveryRequests(requests::WindowRequests);
#[tauri::command]
pub(crate) fn begin_discovery(
    window: tauri::WebviewWindow,
    requests: State<'_, DiscoveryRequests>,
    request_id: String,
) -> Result<()> {
    requests.0.begin(window.label(), request_id)
}
#[tauri::command]
pub(crate) fn cancel_discovery(
    window: tauri::WebviewWindow,
    requests: State<'_, DiscoveryRequests>,
    request_id: String,
) {
    requests.0.cancel(window.label(), &request_id);
}
#[tauri::command]
pub(crate) async fn discover_azure(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, DiscoveryRequests>,
    terms: Vec<String>,
    request_id: String,
) -> Result<culprit_workspace::DiscoveryResult> {
    lang.current()
        .run_async(async {
            ws.connections().preview_discoveries(
                requests.0.run(window.label(), &request_id, ws.connections().discover_azure(&terms)).await?,
            )
        })
        .await
}
#[tauri::command]
pub(crate) async fn discover_aws(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, DiscoveryRequests>,
    terms: Vec<String>,
    regions: Vec<String>,
    request_id: String,
) -> Result<culprit_workspace::DiscoveryResult> {
    lang.current()
        .run_async(async {
            ws.connections().preview_discoveries(
                requests.0.run(window.label(), &request_id, ws.connections().discover_aws(&regions, &terms)).await?,
            )
        })
        .await
}
#[tauri::command]
pub(crate) async fn add_discovered(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    items: Vec<ImportSelection>,
) -> Result<Vec<ConnectionInfo>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().save_reviewed_discoveries(&items))
        .await
}
impl DiscoveryRequests {
    pub(crate) fn close(&self, window: &str) {
        self.0.close(window);
    }
}
