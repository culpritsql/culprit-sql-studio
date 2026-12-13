//! Desktop workspace capability; native work remains with the existing Workspace owner.
use super::localization::AppLang;
use culprit_model::{error::Result, i18n::LanguageContext};
use culprit_workspace::Workspace;
use std::sync::Arc;
use tauri::ipc::{CommandArg, CommandItem, InvokeError};

pub(crate) type Ws<'a> = tauri::State<'a, Arc<Workspace>>;

/// Resolve the workspace and capture the active language once, when a command starts.
pub(crate) struct LocalizedWorkspace<'a> {
    pub(super) ws: Ws<'a>,
    pub(super) language: LanguageContext,
}

impl<'a, R: tauri::Runtime> CommandArg<'a, R> for LocalizedWorkspace<'a> {
    fn from_command(command: CommandItem<'a, R>) -> std::result::Result<Self, InvokeError> {
        let ws = Ws::from_command(CommandItem { key: "ws", ..command })?;
        let language = AppLang::from_command(CommandItem { key: "lang", ..command })?.current();
        Ok(Self { ws, language })
    }
}

/// Store updates can wait for file locks; report reads decode and replay large artifacts. Keep both off UI/runtime threads.
pub(crate) async fn blocking_workspace<T: Send + 'static>(
    ws: Arc<Workspace>,
    language: LanguageContext,
    update: impl FnOnce(&Workspace) -> Result<T> + Send + 'static,
) -> Result<T> {
    blocking_workspace_with_language(ws, move || language, update).await
}

/// A standalone plan may wait in the queue. Resolve its language when the worker starts.
pub(super) async fn blocking_workspace_with_language<T: Send + 'static>(
    ws: Arc<Workspace>,
    language: impl FnOnce() -> LanguageContext + Send + 'static,
    work: impl FnOnce(&Workspace) -> Result<T> + Send + 'static,
) -> Result<T> {
    let queue = ws.blocking().clone();
    queue.run(move || language().run(|| work(&ws))).await
}

#[cfg(test)]
mod command_tests {
    use super::*;
    use crate::commands::localization::AppLanguage;
    use tauri::test::{INVOKE_KEY, get_ipc_response, mock_builder, mock_context, noop_assets};

    #[tauri::command]
    fn current_context(context: LocalizedWorkspace<'_>) -> (String, bool) {
        let admitted = context.ws.roster().require(&culprit_portable_roster::engine_ids::POSTGRES).is_ok();
        (context.language.code().to_owned(), admitted)
    }

    #[test]
    fn each_invocation_uses_the_apps_roster_and_current_language() {
        let language = AppLanguage::default();
        let roster = culprit_portable_roster::builtin_subset(&[]).unwrap();
        let home = std::env::temp_dir().join(format!("culprit-command-context-{}", std::process::id()));
        let app = mock_builder()
            .manage(language.clone())
            .manage(Arc::new(Workspace::open_in(home, Arc::new(roster))))
            .invoke_handler(tauri::generate_handler![current_context])
            .build(mock_context(noop_assets()))
            .unwrap();
        let window = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();
        let origin = if cfg!(windows) { "http://tauri.localhost" } else { "tauri://localhost" };
        for code in ["fr", "en"] {
            assert!(language.set(code));
            let result = get_ipc_response(
                &window,
                tauri::webview::InvokeRequest {
                    cmd: "current_context".into(),
                    callback: tauri::ipc::CallbackFn(0),
                    error: tauri::ipc::CallbackFn(1),
                    url: origin.parse().unwrap(),
                    body: tauri::ipc::InvokeBody::Json(serde_json::json!({"context":{"language":"de"}})),
                    headers: Default::default(),
                    invoke_key: INVOKE_KEY.to_owned(),
                },
            )
            .unwrap();
            assert_eq!(result.deserialize::<(String, bool)>().unwrap(), (code.to_owned(), false));
        }
    }
}

#[cfg(test)]
mod workspace_write_tests {
    use culprit_model::i18n::LanguageContext;

    use super::*;
    use std::time::Duration;

    #[tokio::test(flavor = "current_thread")]
    async fn a_contended_store_write_leaves_the_command_runtime_responsive() {
        let dir = std::env::temp_dir().join(format!("culprit-app-write-lock-{}", std::process::id()));
        let ws = Arc::new(
            Workspace::create_in(
                &dir,
                Arc::new(culprit_portable_roster::builtin_roster()),
                Arc::new(culprit_workspace::secrets::Memory::default()),
            )
            .unwrap(),
        );
        // Let the store create the private lock. Contend on that same file while updating the query.
        ws.queries()
            .put(culprit_workspace::saved::SaveQuery {
                name: "health".into(),
                sql: "SELECT 0".into(),
                ..Default::default()
            })
            .unwrap();
        let held = std::fs::OpenOptions::new().read(true).write(true).open(dir.join("queries.toml.lock")).unwrap();
        held.lock().unwrap();
        let (started, waiting) = tokio::sync::oneshot::channel();
        let write = tokio::spawn(blocking_workspace(ws.clone(), LanguageContext::english(), move |ws| {
            let _ = started.send(());
            ws.queries().put(culprit_workspace::saved::SaveQuery {
                name: "health".into(),
                sql: "SELECT 1".into(),
                ..Default::default()
            })
        }));
        tokio::time::timeout(Duration::from_secs(2), waiting).await.unwrap().unwrap();
        let runtime_progressed_while_waiting = !write.is_finished();
        drop(held);
        let saved = tokio::time::timeout(Duration::from_secs(2), write).await.unwrap().unwrap().unwrap();
        assert!(runtime_progressed_while_waiting);
        assert_eq!(saved.name, "health");
        let queries = ws.queries().list().unwrap();
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].sql, "SELECT 1");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
