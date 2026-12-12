//! Desktop workspace capability; native work remains with the existing Workspace owner.
use culprit_core::{Result, i18n::LanguageContext};
use culprit_workspace::Workspace;
use std::sync::Arc;

pub(crate) type Ws<'a> = tauri::State<'a, std::sync::Arc<culprit_workspace::Workspace>>;
/// Store updates can wait for file locks; report reads decode and replay large artifacts. Keep both off UI/runtime threads.
pub(crate) async fn blocking_workspace<T: Send + 'static>(
    ws: Arc<Workspace>,
    language: LanguageContext,
    update: impl FnOnce(&Workspace) -> Result<T> + Send + 'static,
) -> Result<T> {
    culprit_workspace::run_blocking(move || language.run(|| update(&ws))).await
}
#[cfg(test)]
mod workspace_write_tests {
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
        ws.save_query(culprit_workspace::saved::SaveQuery {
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
            ws.save_query(culprit_workspace::saved::SaveQuery {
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
        let queries = ws.saved_queries().unwrap();
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].sql, "SELECT 1");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
