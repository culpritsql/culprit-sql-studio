//! Archive capability: typed metadata plus source-free evidence reads, one existing request owner per window.
use super::workspace::{Ws, blocking_workspace};
use crate::requests;
use culprit_core::*;
use culprit_read::cancellation::CollectionCancellation;
use tauri::State;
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
#[tauri::command]
pub(crate) async fn warehouse_connections(ws: Ws<'_>) -> Result<Vec<WarehouseConnectionInfo>> {
    blocking_workspace(ws.inner().clone(), |ws| ws.warehouse_connections()).await
}
#[tauri::command]
pub(crate) async fn add_warehouse_connection(
    ws: Ws<'_>,
    input: SaveWarehouseConnection,
) -> Result<WarehouseConnectionInfo> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.add_warehouse_connection(input)).await
}
#[tauri::command]
pub(crate) async fn remove_warehouse_connection(ws: Ws<'_>, connection: WarehouseConnectionRef) -> Result<()> {
    blocking_workspace(ws.inner().clone(), move |ws| ws.remove_warehouse_connection(&connection)).await
}
#[derive(Default)]
struct ReadCancellation(CollectionCancellation);
impl Drop for ReadCancellation {
    fn drop(&mut self) {
        self.0.cancel();
    }
}
#[tauri::command]
pub(crate) async fn warehouse_resources(
    ws: Ws<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    connection: WarehouseConnectionRef,
    request: PublishedResourceRequest,
    request_id: String,
) -> Result<PublishedResources> {
    let lang = culprit_core::i18n::current().code.clone();
    let cancellation = ReadCancellation::default();
    let token = &cancellation.0;
    requests
        .0
        .run_settled(window.label(), &request_id, token, |permit| async move {
            let _permit = permit;
            culprit_core::i18n::scope_async(&lang, async {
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
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    connection: WarehouseConnectionRef,
    request: WarehouseFleetRequest,
    request_id: String,
) -> Result<WarehouseFleetReport> {
    let lang = culprit_core::i18n::current().code.clone();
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
                    .into_iter()
                    .chain(report.rows.iter().map(|row| row.engine))
                    .chain(report.collector_targets.iter().flatten().map(|target| target.engine))
                {
                    ws.roster().require(&engine)?;
                }
                Ok(report)
            };
            culprit_core::i18n::scope_async(&lang, fut).await
        })
        .await
}
#[tauri::command]
pub(crate) async fn warehouse_incident(
    ws: Ws<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    connection: WarehouseConnectionRef,
    resource: PublishedResourceSelector,
    around: String,
    request_id: String,
) -> Result<WarehouseIncidentView> {
    let lang = culprit_core::i18n::current().code.clone();
    let cancellation = ReadCancellation::default();
    let token = &cancellation.0;
    requests
        .0
        .run_settled(window.label(), &request_id, token, |permit| async move {
            let _permit = permit;
            let report =
                culprit_core::i18n::scope_async(&lang, ws.warehouse_incident(&connection, &resource, &around, token))
                    .await?;
            Ok(culprit_core::i18n::scope(&lang, || WarehouseIncidentView::new(report)))
        })
        .await
}
#[tauri::command]
pub(crate) async fn warehouse_window(
    ws: Ws<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    connection: WarehouseConnectionRef,
    request: WarehouseWindowQuery,
    request_id: String,
) -> Result<WarehouseWindowReport> {
    let lang = culprit_core::i18n::current().code.clone();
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
                if let Some(workload) = report.workload.analysis() {
                    for section in &workload.sections {
                        if let Some(changes) = &section.comparison.changes {
                            ws.roster().require(&changes.engine)?;
                        }
                        if let Some(workload) = &section.analysis.workload {
                            for query in &workload.queries {
                                for plan in query.plan.iter().chain(
                                    query.plan_history.iter().filter_map(|history| history.captured_plan.as_ref()),
                                ) {
                                    ws.plan_view(plan)?;
                                }
                            }
                        }
                    }
                }
                Ok(report)
            };
            culprit_core::i18n::scope_async(&lang, fut).await
        })
        .await
}
#[tauri::command]
pub(crate) async fn warehouse_artifacts(
    ws: Ws<'_>,
    window: tauri::WebviewWindow,
    requests: State<'_, WarehouseRequests>,
    connection: WarehouseConnectionRef,
    request: WarehouseArtifactQuery,
    request_id: String,
) -> Result<WarehouseArtifactReport> {
    let lang = culprit_core::i18n::current().code.clone();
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
                Ok(report)
            };
            culprit_core::i18n::scope_async(&lang, fut).await
        })
        .await
}
#[cfg(test)]
mod tests;
