//! Desktop files capability; native work remains with the existing Workspace owner.
use super::localization::AppLang;
use super::workspace::{Ws, blocking_workspace};
use crate::screenshot;
use culprit_model::error::{Error, Result};
use culprit_workspace::ConnectionInfo;
use tauri::AppHandle;

#[tauri::command]
pub(crate) async fn save_file(ws: Ws<'_>, lang: AppLang<'_>, name: String, contents: String) -> Result<String> {
    let language = lang.current();
    ws.blocking()
        .run(move || {
            language.run(|| {
                culprit_workspace::files::save_to_downloads(&name, &contents).map(|path| path.display().to_string())
            })
        })
        .await
}
/// Copy a picture of part of the window to the clipboard as PNG; nothing is written to disk.
#[tauri::command]
pub(crate) async fn screenshot(webview: tauri::Webview, lang: AppLang<'_>, area: screenshot::Area) -> Result<()> {
    screenshot::copy(&webview, area, lang.current()).await
}
/// Open the selected engine's file picker. Only the chosen connection string reaches the form.
#[tauri::command]
pub(crate) async fn choose_database_file(
    app: AppHandle,
    ws: Ws<'_>,
    lang: AppLang<'_>,
    engine: culprit_model::EngineId,
) -> Result<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    lang.current()
        .run_async(async {
            let owner = ws.roster().require(&engine)?;
            let connection = &owner.spec().connection.connect;
            let file = connection.file.ok_or_else(|| {
                Error::invalid(culprit_model::message!("desktop.files.no_database_file", engine = connection.choice))
            })?;
            let (sender, receiver) = tokio::sync::oneshot::channel();
            app.dialog()
                .file()
                .set_title(culprit_model::t!("desktop.files.choose_database", engine = connection.choice))
                .add_filter(
                    culprit_model::t!("desktop.files.database_filter", engine = connection.choice),
                    file.extensions,
                )
                .pick_file(move |picked| {
                    let _ = sender.send(picked);
                });
            let Some(picked) = receiver.await.ok().flatten() else { return Ok(None) };
            let path = picked
                .into_path()
                .map_err(|e| Error::invalid(culprit_model::t!("desktop.files.unreadable", error = e.to_string())))?;
            Ok(Some(file.input(&path.to_string_lossy())))
        })
        .await
}
#[tauri::command]
pub(crate) async fn choose_ca_certificate(app: AppHandle, lang: AppLang<'_>) -> Result<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    lang.current()
        .run_async(async {
            let (sender, receiver) = tokio::sync::oneshot::channel();
            app.dialog()
                .file()
                .set_title(culprit_model::t!("ui.connection_security.choose_ca"))
                .add_filter(culprit_model::t!("ui.connection_security.certificate_files"), &["pem", "crt", "cer"])
                .pick_file(move |picked| {
                    let _ = sender.send(picked);
                });
            let Some(picked) = receiver.await.ok().flatten() else { return Ok(None) };
            let path = picked
                .into_path()
                .map_err(|_| Error::invalid(culprit_model::t!("ui.connection_security.unreadable_ca")))?;
            Ok(Some(path.to_string_lossy().into_owned()))
        })
        .await
}
#[tauri::command]
pub(crate) async fn choose_ssh_identity(app: AppHandle, lang: AppLang<'_>) -> Result<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    lang.current()
        .run_async(async {
            let (sender, receiver) = tokio::sync::oneshot::channel();
            app.dialog().file().set_title(culprit_model::t!("desktop.files.choose_ssh_identity")).pick_file(
                move |picked| {
                    let _ = sender.send(picked);
                },
            );
            let Some(picked) = receiver.await.ok().flatten() else { return Ok(None) };
            let path = picked
                .into_path()
                .map_err(|_| Error::invalid(culprit_model::message!("ui.ssh_fields.identity_unreadable")))?;
            Ok(Some(path.to_string_lossy().into_owned()))
        })
        .await
}
/// Choose the connection's query log in a native file dialog. Culprit opens the dialog itself, so the window never gets
/// file system access: only the file the person picked reaches the workspace, which checks it holds statements before
/// saving it. `None` when the dialog was cancelled.
#[tauri::command]
pub(crate) async fn choose_query_log(
    app: AppHandle,
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: super::connections::SavedConnectionTarget,
) -> Result<Option<ConnectionInfo>> {
    use tauri_plugin_dialog::DialogExt;
    let language = lang.current();
    language
        .run_async(async {
            // Start where the log is, or beside the database file.
            let start = culprit_workspace::Connections::query_log_folder(&target.select(&ws.connections())?.info()?);
            let (sender, receiver) = tokio::sync::oneshot::channel();
            let mut dialog = app
                .dialog()
                .file()
                .set_title(culprit_model::t!("desktop.files.choose_query_log"))
                .add_filter(culprit_model::t!("desktop.files.logs_filter"), &["log", "jsonl", "ndjson", "txt"]);
            if let Some(dir) = start {
                dialog = dialog.set_directory(dir);
            }
            dialog.pick_file(move |picked| {
                let _ = sender.send(picked);
            });
            let Some(picked) = receiver.await.ok().flatten() else { return Ok(None) };
            let path = picked
                .into_path()
                .map_err(|e| Error::invalid(culprit_model::t!("desktop.files.unreadable", error = e.to_string())))?;
            blocking_workspace(ws.inner().clone(), language.clone(), move |ws| {
                target
                    .select(&ws.connections())?
                    .apply_edits([culprit_workspace::ConnectionEdit::QueryLog(Some(&path))])
                    .map(Some)
            })
            .await
        })
        .await
}
