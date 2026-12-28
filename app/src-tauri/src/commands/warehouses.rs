//! Archive capability: typed metadata plus source-free evidence reads, one existing request owner per window.

use super::localization::AppLang;
use super::presentation::granted;
use super::workspace::{LocalizedWorkspace, Ws, blocking_workspace};
use crate::requests;
use culprit_core::*;
use culprit_model::error::Result;
use culprit_protocol::{
    PublishedResourceRequest, PublishedResourceSelector, WarehouseArtifactQuery, WarehouseFleetReport,
    WarehouseFleetRequest, WarehouseWindowComparisonQuery, WarehouseWindowQuery,
};
use culprit_protocol::{SaveWarehouseConnection, WarehouseConnectionInfo, WarehouseConnectionRef};
use tauri::State;
use tokio_util::sync::CancellationToken;
pub(crate) struct WarehouseRequests(requests::WindowRequests);
impl Default for WarehouseRequests {
    fn default() -> Self {
        Self(requests::WindowRequests::serialized())
    }
}
impl WarehouseRequests {
    pub fn close(&self, window: &str) {
        self.0.close(window);
    }
}
#[tauri::command]
pub(crate) fn begin_warehouse_read(
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    request_id: String,
) -> Result<()> {
    requests.0.begin(window.label(), request_id)
}
#[tauri::command]
pub(crate) fn cancel_warehouse_read(
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    request_id: String,
) {
    requests.0.cancel(window.label(), &request_id);
}
/// Installed readers only. No saved connection, credentials or remote requests.
#[tauri::command]
pub(crate) fn warehouse_connection_kinds() -> (Vec<String>, Vec<String>) {
    use culprit_workspace::evidence::{builtin_recovery_registry, builtin_store_registry};

    fn names(kinds: Vec<&str>) -> Vec<String> {
        kinds.into_iter().map(str::to_owned).collect()
    }
    (names(builtin_store_registry().kinds()), names(builtin_recovery_registry().kinds()))
}

#[tauri::command]
pub(crate) async fn warehouse_connections(ws: Ws<'_>, lang: AppLang<'_>) -> Result<Vec<WarehouseConnectionInfo>> {
    blocking_workspace(ws.inner().clone(), lang.current(), |ws| ws.warehouse_connections()).await
}
#[tauri::command]
pub(crate) async fn add_warehouse_connection(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    input: SaveWarehouseConnection,
) -> Result<WarehouseConnectionInfo> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.add_warehouse_connection(input)).await
}
#[tauri::command]
pub(crate) async fn remove_warehouse_connection(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    connection: WarehouseConnectionRef,
) -> Result<()> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.remove_warehouse_connection(&connection)).await
}
#[derive(Default)]
struct ReadCancellation(CancellationToken);
impl Drop for ReadCancellation {
    fn drop(&mut self) {
        self.0.cancel();
    }
}
#[tauri::command]
pub(crate) async fn warehouse_resources(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    connection: WarehouseConnectionRef,
    request: PublishedResourceRequest,
    request_id: String,
) -> Result<PublishedResources> {
    let language = lang.current();
    let cancellation = ReadCancellation::default();
    let token = &cancellation.0;
    requests
        .0
        .run_settled(window.label(), &request_id, token, |permit| async move {
            let _permit = permit;
            language
                .run_async(async {
                    let report = ws.warehouse_resources(&connection, &request, token).await?;
                    for resource in &report.resources {
                        ws.roster().require(&resource.engine)?;
                    }
                    Ok(report)
                })
                .await
        })
        .await
}
#[tauri::command]
pub(crate) async fn warehouse_fleet(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    connection: WarehouseConnectionRef,
    request: WarehouseFleetRequest,
    request_id: String,
) -> Result<WarehouseFleetReport> {
    let language = lang.current();
    let cancellation = ReadCancellation::default();
    let token = &cancellation.0;
    requests
        .0
        .run_settled(window.label(), &request_id, token, |permit| async move {
            let fut = async {
                let report = match permit {
                    Some(permit) => {
                        ws.warehouse_fleet_with_permit(
                            &connection,
                            &request,
                            token,
                            culprit_workspace::evidence::EvidenceReadPermit::from(permit),
                        )
                        .await
                    }
                    None => ws.warehouse_fleet(&connection, &request, token).await,
                }?;
                for engine in report
                    .request
                    .filter
                    .engine
                    .iter()
                    .chain(report.rows.iter().map(|row| &row.engine))
                    .chain(report.collector_targets.iter().flatten().map(|target| &target.engine))
                {
                    ws.roster().require(engine)?;
                }
                Ok(report)
            };
            language.run_async(fut).await
        })
        .await
}
#[tauri::command]
pub(crate) async fn warehouse_incident(
    context: LocalizedWorkspace<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    connection: WarehouseConnectionRef,
    resource: PublishedResourceSelector,
    around: String,
    request_id: String,
) -> Result<WarehouseIncidentView> {
    let LocalizedWorkspace { ws, language } = context;
    let cancellation = ReadCancellation::default();
    let token = &cancellation.0;
    requests
        .0
        .run_settled(window.label(), &request_id, token, |permit| async move {
            let _permit = permit;
            let report = language.run_async(ws.warehouse_incident(&connection, &resource, &around, token)).await?;
            ws.roster().admit_value(&report)?;
            Ok(language.run(|| WarehouseIncidentView::new(report)))
        })
        .await
}
#[tauri::command]
pub(crate) async fn warehouse_window(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    connection: WarehouseConnectionRef,
    request: WarehouseWindowQuery,
    request_id: String,
) -> Result<culprit_model::PresentedJson> {
    let language = lang.current();
    let cancellation = ReadCancellation::default();
    let token = &cancellation.0;
    requests
        .0
        .run_settled(window.label(), &request_id, token, |permit| async move {
            let fut = async {
                let report = match permit {
                    Some(permit) => {
                        ws.warehouse_window_with_permit(
                            &connection,
                            &request,
                            token,
                            culprit_workspace::evidence::EvidenceReadPermit::from(permit),
                        )
                        .await
                    }
                    None => ws.warehouse_window(&connection, &request, token).await,
                }?;
                culprit_workspace::admit_window_reply(ws.roster(), &report, &request.resource.database)?;
                granted(ws.roster(), &report)
            };
            language.run_async(fut).await
        })
        .await
}
#[tauri::command]
pub(crate) async fn warehouse_window_comparison(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    connection: WarehouseConnectionRef,
    request: WarehouseWindowComparisonQuery,
    request_id: String,
) -> Result<culprit_model::PresentedJson> {
    let language = lang.current();
    let cancellation = ReadCancellation::default();
    let token = &cancellation.0;
    requests
        .0
        .run_settled(window.label(), &request_id, token, |permit| async move {
            let permit = permit.map(culprit_workspace::evidence::EvidenceReadPermit::from);
            let fut = async {
                let reply = ws.warehouse_window_comparison(&connection, request, token, permit).await?;
                ws.roster().admit_value(&reply)?;
                granted(ws.roster(), &reply)
            };
            language.run_async(fut).await
        })
        .await
}
#[tauri::command]
pub(crate) async fn warehouse_artifacts(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    connection: WarehouseConnectionRef,
    request: WarehouseArtifactQuery,
    request_id: String,
) -> Result<culprit_model::PresentedJson> {
    let language = lang.current();
    let cancellation = ReadCancellation::default();
    let token = &cancellation.0;
    requests
        .0
        .run_settled(window.label(), &request_id, token, |permit| async move {
            let fut = async {
                let report = match permit {
                    Some(permit) => {
                        ws.warehouse_artifacts_with_permit(
                            &connection,
                            &request,
                            token,
                            culprit_workspace::evidence::EvidenceReadPermit::from(permit),
                        )
                        .await
                    }
                    None => ws.warehouse_artifacts(&connection, &request, token).await,
                }?;
                for record in &report.records {
                    ws.roster().require(&record.engine)?;
                    for plan in record.artifacts.iter().filter_map(|artifact| artifact.plan.as_deref()) {
                        ws.plan_view(plan)?;
                    }
                }
                granted(ws.roster(), &report)
            };
            language.run_async(fut).await
        })
        .await
}
#[cfg(test)]
mod tests;
