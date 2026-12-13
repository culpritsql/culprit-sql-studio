//! The native dialog delegates one selected artifact; the webview never receives general filesystem access.
use crate::commands::localization::AppLang;
use crate::requests;
use culprit_model::{
    error::{Error, Result},
    error_detail::CollectionStop,
    limits::OperationGuard,
};
use culprit_protocol::reports::incident_history_report::IncidentHistoryReport;
use culprit_read::cancellation::CollectionCancellation;
use tauri::State;
use tauri_plugin_dialog::DialogExt;

pub(crate) struct HistoryImports(pub(crate) requests::WindowRequests);
impl Default for HistoryImports {
    fn default() -> Self {
        Self(requests::WindowRequests::serialized())
    }
}
#[tauri::command]
pub(crate) fn begin_incident_history(
    window: tauri::WebviewWindow,
    requests: State<'_, HistoryImports>,
    request_id: String,
) -> Result<()> {
    requests.0.begin(window.label(), request_id)
}
#[tauri::command]
pub(crate) fn cancel_incident_history(
    window: tauri::WebviewWindow,
    requests: State<'_, HistoryImports>,
    request_id: String,
) {
    requests.0.cancel(window.label(), &request_id);
}
#[tauri::command]
pub(crate) async fn open_incident_history(
    ws: crate::commands::workspace::Ws<'_>,
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    requests: State<'_, HistoryImports>,
    lang: AppLang<'_>,
    request_id: String,
) -> Result<Option<IncidentHistoryReport>> {
    let language = lang.current();
    language
        .run_async(async {
            let cancellation = CollectionCancellation::default();
            requests
                .0
                .run_settled(window.label(), &request_id, &cancellation, |permit| async {
                    let (sender, receiver) = tokio::sync::oneshot::channel();
                    app.dialog()
                        .file()
                        .set_title(culprit_model::t!("view.incident_history.import.title"))
                        .add_filter(culprit_model::t!("view.incident_history.import.filter"), &["jsonl", "ndjson"])
                        .pick_file(move |picked| {
                            let _ = sender.send(picked);
                        });
                    let picked = tokio::select! {
                        biased;
                        _ = cancellation.cancelled() => return Err(CollectionStop::Cancelled.error()),
                        picked = receiver => picked.map_err(|_| Error::invalid(culprit_model::t!("view.incident_history.import.unreadable")))?,
                    };
                    let Some(picked) = picked else { return Ok(None) };
                    let path = picked
                        .into_path()
                        .map_err(|_| Error::invalid(culprit_model::t!("view.incident_history.import.unreadable")))?;
                    let guard = OperationGuard::new(culprit_workspace::incident_history::HISTORY_IMPORT_TIMEOUT)?;
                    let operation = guard.handle();
                    let worker_language = language.clone();
                    let work = ws.blocking().run(move || {
                        let _permit = permit;
                        operation.check()?;
                        worker_language.run(|| culprit_workspace::incident_history::import_file(&path, &operation))
                    });
                    tokio::pin!(work);
                    tokio::select! {
                        biased;
                        _ = cancellation.cancelled() => {
                            drop(guard);
                            let _ = work.await;
                            Err(CollectionStop::Cancelled.error())
                        }
                        result = &mut work => result.map(Some),
                    }
                })
                .await
        })
        .await
}
