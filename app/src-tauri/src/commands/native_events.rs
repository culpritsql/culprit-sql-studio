//! The native picker delegates only the selected XML. Imported labels never select a database or native source.
use super::localization::AppLang;
use super::workspace::Ws;
use crate::requests;
use culprit_model::{error::Result, error_detail::CollectionStop, plan::NativeLogLimits};
use culprit_workspace::NativeLogFormat;
use culprit_workspace::native_logs::{LOG_IMPORT_TIMEOUT, formats};
use tauri::State;
use tauri_plugin_dialog::DialogExt;
use tokio_util::sync::CancellationToken;

pub(crate) struct EventImports(pub(crate) requests::WindowRequests);
impl Default for EventImports {
    fn default() -> Self {
        Self(requests::WindowRequests::serialized())
    }
}

#[tauri::command]
pub(crate) fn begin_native_events(
    window: tauri::WebviewWindow,
    requests: State<'_, EventImports>,
    request_id: String,
) -> Result<()> {
    requests.0.begin(window.label(), request_id)
}
#[tauri::command]
pub(crate) fn cancel_native_events(
    window: tauri::WebviewWindow,
    requests: State<'_, EventImports>,
    request_id: String,
) {
    requests.0.cancel(window.label(), &request_id);
}
#[tauri::command]
pub(crate) async fn open_native_events(
    ws: Ws<'_>,
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    requests: State<'_, EventImports>,
    lang: AppLang<'_>,
    request_id: String,
) -> Result<Option<culprit_model::PresentedJson>> {
    let language = lang.current();
    language
        .run_async(async {
            let cancellation = CancellationToken::new();
            requests
                .0
                .run_settled(window.label(), &request_id, &cancellation, |permit| async {
                    let (sender, receiver) = tokio::sync::oneshot::channel();
                    app.dialog()
                        .file()
                        .set_title(culprit_model::t!("native_events.import.title"))
                        .add_filter(
                            culprit_model::t!("native_events.import.filter_xel"),
                            &formats::event_extensions().collect::<Vec<_>>(),
                        )
                        .pick_file(move |picked| {
                            let _ = sender.send(picked);
                        });
                    let picked = tokio::select! { biased;
                        _ = cancellation.cancelled() => return Err(CollectionStop::Cancelled.error()),
                        picked = receiver => picked.map_err(|_| unreadable())?,
                    };
                    let Some(picked) = picked else { return Ok(None) };
                    let path = picked.into_path().map_err(|_| unreadable())?;
                    let format = format_for_path(&path)?;
                    let analysis = requests::settle_import(
                        ws.blocking(),
                        permit,
                        &cancellation,
                        LOG_IMPORT_TIMEOUT,
                        move |operation| {
                            culprit_workspace::native_logs::analyze_file_with(
                                &path,
                                format,
                                NativeLogLimits::default(),
                                operation,
                            )
                        },
                    )
                    .await?;
                    let (analysis, target) = culprit_workspace::native_logs::prepare_presentation(
                        analysis,
                        ws.roster(),
                        culprit_model::AdviceDisclosure::Granted,
                    )?;
                    culprit_model::present_json_value(&analysis, target)
                        .map(|value| Some(culprit_model::PresentedJson(value)))
                })
                .await
        })
        .await
}

pub(crate) fn format_for_path(path: &std::path::Path) -> Result<NativeLogFormat> {
    path.extension().and_then(|ext| ext.to_str()).and_then(formats::event_format).ok_or_else(unreadable)
}

fn unreadable() -> culprit_model::error::Error {
    culprit_model::error::Error::invalid(culprit_model::t!("native_events.import.unreadable"))
}

#[cfg(test)]
mod tests;
