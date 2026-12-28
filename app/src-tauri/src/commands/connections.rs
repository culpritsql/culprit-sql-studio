//! Desktop connections capability; native work remains with the existing Workspace owner.
use super::localization::AppLang;
use super::operation_error::{DesktopAttempt, DesktopError, DesktopResult};
use super::workspace::{LocalizedWorkspace, Ws, blocking_workspace};
use crate::requests;
use culprit_model::Secret;
use culprit_model::error::Result;
use culprit_workspace::SshConfig;
use culprit_workspace::{
    ConnectionEdit, ConnectionInfo, ConnectionSettings, ImportCandidate, ImportSelection, ImportSource, NewConnection,
    ParsedConnection, ProbeRequest, SkippedImport,
};
use tauri::State;
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};

/// A saved command must use the endpoint shown to the person making the request.
#[derive(serde::Deserialize)]
pub(crate) struct SavedConnectionTarget {
    pub(crate) name: String,
    pub(crate) preference_scope: String,
}

impl SavedConnectionTarget {
    pub(crate) fn select<'a>(
        &'a self,
        connections: &'a culprit_workspace::Connections<'_>,
    ) -> Result<culprit_workspace::SelectedConnection<'a>> {
        connections.displayed(&self.name, &self.preference_scope)
    }

    pub(crate) fn report<'a>(
        &self,
        workspace: &'a culprit_workspace::Workspace,
    ) -> Result<culprit_workspace::LocalSavedReport<'a>> {
        let connections = workspace.connections();
        let selection = self.select(&connections)?;
        workspace.selected_report(&selection)
    }

    /// The connection as a window shows it right now.
    #[cfg(test)]
    pub(crate) fn shown(ws: &culprit_workspace::Workspace, name: &str) -> Self {
        let preference_scope = ws.connections().get(name).unwrap().preference_scope;
        Self { name: name.into(), preference_scope }
    }
}

pub(crate) struct ConnectionTests(requests::WindowRequests);
impl ConnectionTests {
    async fn run(
        &self,
        workspace: &culprit_workspace::Workspace,
        window: &str,
        request_id: &str,
        request: ProbeRequest<'_>,
        preference_scope: Option<&str>,
        asked_for: Option<bool>,
    ) -> DesktopResult<DesktopAttempt> {
        let reject = DesktopError::for_call(asked_for);
        let attempt = workspace
            .observed_probe_for_target(request, preference_scope, |task| self.0.run_read(window, request_id, task))
            .await
            .map_err(reject)?;
        DesktopAttempt::probe(attempt, asked_for, workspace.roster()).map_err(reject)
    }
}

impl Default for ConnectionTests {
    fn default() -> Self {
        Self(requests::WindowRequests::serialized())
    }
}
#[tauri::command]
pub(crate) async fn connections(ws: Ws<'_>, lang: AppLang<'_>) -> Result<Vec<ConnectionInfo>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().list()).await
}
#[tauri::command]
pub(crate) fn parse_connection(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    input: Secret,
    engine: Option<culprit_model::EngineId>,
    ssh: bool,
) -> Result<ParsedConnection> {
    lang.current().run(|| preview_connection(&ws, input.expose_secret(), engine, ssh))
}

fn preview_connection(
    ws: &culprit_workspace::Workspace,
    input: &str,
    engine: Option<culprit_model::EngineId>,
    ssh: bool,
) -> Result<ParsedConnection> {
    ws.connections().parse(input, engine, ssh)
}
#[tauri::command]
pub(crate) async fn test_connection(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    window: tauri::WebviewWindow,
    tests: State<'_, ConnectionTests>,
    input: NewConnection,
    request_id: String,
    asked_for: Option<bool>,
) -> DesktopResult<DesktopAttempt> {
    lang.current()
        .run_async(tests.run(&ws, window.label(), &request_id, ProbeRequest::Draft(&input), None, asked_for))
        .await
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
    context: LocalizedWorkspace<'_>,
    window: tauri::WebviewWindow,
    tests: State<'_, ConnectionTests>,
    target: SavedConnectionTarget,
    ssh: Option<SshConfig>,
    request_id: String,
    asked_for: Option<bool>,
) -> DesktopResult<DesktopAttempt> {
    let LocalizedWorkspace { ws, language } = context;
    language
        .run_async(tests.run(
            &ws,
            window.label(),
            &request_id,
            ProbeRequest::Ssh { name: &target.name, ssh },
            Some(&target.preference_scope),
            asked_for,
        ))
        .await
}
#[tauri::command]
pub(crate) async fn set_ssh(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    ssh: Option<SshConfig>,
) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        target.select(&ws.connections())?.apply_edits([ConnectionEdit::Ssh(ssh)])
    })
    .await
}
#[tauri::command]
pub(crate) async fn add_connection(ws: Ws<'_>, lang: AppLang<'_>, input: NewConnection) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().add(input)).await
}
#[tauri::command]
pub(crate) async fn remove_connection(
    app: tauri::AppHandle,
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
) -> Result<()> {
    let warnings = blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        Ok(target.select(&ws.connections())?.remove()?.into_warnings())
    })
    .await?;
    if !warnings.is_empty() {
        app.dialog().message(warnings.join("\n")).kind(MessageDialogKind::Warning).show(|_| {});
    }
    Ok(())
}
#[tauri::command]
pub(crate) async fn set_connection_settings(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    settings: ConnectionSettings,
) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        target.select(&ws.connections())?.apply_edits([ConnectionEdit::Settings(&settings)])
    })
    .await
}
#[tauri::command]
pub(crate) async fn test_connection_settings(
    context: LocalizedWorkspace<'_>,
    window: tauri::WebviewWindow,
    tests: State<'_, ConnectionTests>,
    target: SavedConnectionTarget,
    settings: ConnectionSettings,
    request_id: String,
    asked_for: Option<bool>,
) -> DesktopResult<DesktopAttempt> {
    let LocalizedWorkspace { ws, language } = context;
    language
        .run_async(tests.run(
            &ws,
            window.label(),
            &request_id,
            ProbeRequest::Settings { name: &target.name, settings: &settings },
            Some(&target.preference_scope),
            asked_for,
        ))
        .await
}
#[tauri::command]
pub(crate) async fn rename_connection(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    new: String,
) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| target.select(&ws.connections())?.rename(&new))
        .await
}
#[tauri::command]
pub(crate) async fn validate_password_target(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
) -> Result<()> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        target.select(&ws.connections())?.password_prompt().map(|_| ())
    })
    .await
}
#[tauri::command]
pub(crate) async fn set_password(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    password: Secret,
) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        target.select(&ws.connections())?.password_prompt()?.save(&password)
    })
    .await
}
#[tauri::command]
pub(crate) async fn import_candidates(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    source: Option<ImportSource>,
) -> Result<Vec<ImportCandidate>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().preview_imports(source)).await
}
#[tauri::command]
pub(crate) async fn import_skipped(ws: Ws<'_>, lang: AppLang<'_>) -> Result<Vec<SkippedImport>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| Ok(ws.connections().last_import_skipped())).await
}
#[tauri::command]
pub(crate) async fn import_connections(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    items: Vec<ImportSelection>,
) -> Result<Vec<ConnectionInfo>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().save_reviewed_imports(&items))
        .await
}
#[tauri::command]
pub(crate) async fn set_query_log(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    target: SavedConnectionTarget,
    path: Option<String>,
) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        target
            .select(&ws.connections())?
            .apply_edits([ConnectionEdit::QueryLog(path.as_deref().map(std::path::Path::new))])
    })
    .await
}
impl ConnectionTests {
    pub(crate) fn close(&self, window: &str) {
        self.0.close(window);
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::Secret;

    use super::*;

    use culprit_portable_roster::builtin_roster;
    use culprit_workspace::Workspace;
    use std::sync::Arc;
    use tauri::Manager;

    #[tokio::test]
    async fn connection_list_matches_the_workspace_and_refuses_an_excluded_engine() {
        let home = std::env::temp_dir().join(format!("culprit-desktop-connection-admission-{}", std::process::id()));
        let full = Arc::new(Workspace::open_in(&home, Arc::new(builtin_roster())));
        full.connections()
            .add(NewConnection {
                name: "shop".into(),
                input: "postgres://reader@database.invalid/orders".into(),
                ..Default::default()
            })
            .unwrap();
        let app = tauri::test::mock_app();
        assert!(app.manage(crate::commands::localization::AppLanguage::default()));
        assert!(app.manage(full.clone()));
        assert_eq!(
            serde_json::to_vec(&connections(app.state(), app.state()).await.unwrap()).unwrap(),
            serde_json::to_vec(&full.connections().list().unwrap()).unwrap()
        );

        let app = tauri::test::mock_app();
        assert!(app.manage(crate::commands::localization::AppLanguage::default()));
        let excluded = Arc::new(Workspace::open_in(
            &home,
            Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap()),
        ));
        assert!(app.manage(excluded));
        let error = connections(app.state(), app.state()).await.unwrap_err();
        std::fs::remove_dir_all(&home).unwrap();
        assert_eq!(error.message, "Can't tell which database engine this is");
        assert_eq!(error.hint.as_deref(), Some("postgres"));
    }

    #[tokio::test]
    async fn validate_password_target_refuses_missing_excluded_missing_driver_and_non_password_targets() {
        use culprit_model::{AuthKind, EngineId, Roster, error::ErrorCode};
        use culprit_portable_roster::engine_ids;
        use culprit_workspace::{ProviderConstructionPolicy, ProviderRegistration};

        static NO_DRIVER_ID: EngineId = EngineId::from_static("fixture-desktop-pw-nodriver");
        static NO_DRIVER_PROFILE: std::sync::OnceLock<&'static culprit_model::Profile> = std::sync::OnceLock::new();
        let nodriver_profile = *NO_DRIVER_PROFILE.get_or_init(|| {
            let base = builtin_roster().require(&engine_ids::POSTGRES).unwrap().spec();
            Box::leak(Box::new(culprit_model::Profile {
                id: &NO_DRIVER_ID,
                debug_name: "FixtureDesktopPwNoDriver",
                products: base.products,
                connection: base.connection,
                plan: base.plan,
                grammar: base.grammar,
                catalog: base.catalog,
                capabilities: base.capabilities,
                reporting: base.reporting,
            }))
        });

        let home = std::env::temp_dir().join(format!("culprit-desktop-validate-pw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let full = Arc::new(Workspace::open_in(&home, Arc::new(builtin_roster())));
        full.connections()
            .add(NewConnection {
                name: "pg-pw".into(),
                input: "postgres://reader@database.invalid/orders".into(),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
        full.connections()
            .add(NewConnection {
                name: "pg-entra".into(),
                input: "postgres://reader@database.invalid/orders".into(),
                auth: Some(AuthKind::ENTRA),
                ..Default::default()
            })
            .unwrap();

        let nodriver_roster = Arc::new(Roster::new([nodriver_profile], &[&NO_DRIVER_ID]).unwrap());
        let seeder = Workspace::open_in(&home, nodriver_roster.clone())
            .with_provider(
                NO_DRIVER_ID.clone(),
                ProviderRegistration::new(
                    NO_DRIVER_ID.clone(),
                    Arc::new(|_, _| Err(culprit_model::error::Error::internal("seeder factory"))),
                    ProviderConstructionPolicy::DeferredNativeWork,
                    vec![],
                )
                .unwrap(),
            )
            .unwrap();
        seeder
            .connections()
            .add(NewConnection {
                name: "nodriver-pw".into(),
                input: "database.invalid:5432".into(),
                engine: Some(NO_DRIVER_ID.clone()),
                database: Some("orders".into()),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();

        let displayed = |name: &str| {
            let workspace = if name == "nodriver-pw" { &seeder } else { full.as_ref() };
            let info = workspace.connections().get(name).unwrap();
            SavedConnectionTarget { name: info.name, preference_scope: info.preference_scope }
        };
        let missing = SavedConnectionTarget { name: "missing".into(), preference_scope: String::new() };
        let full_app = tauri::test::mock_app();
        assert!(full_app.manage(crate::commands::localization::AppLanguage::default()));
        assert!(full_app.manage(full.clone()));
        assert!(validate_password_target(full_app.state(), full_app.state(), displayed("pg-pw")).await.is_ok());
        assert_eq!(
            validate_password_target(full_app.state(), full_app.state(), missing).await.unwrap_err().code,
            ErrorCode::NotFound
        );
        assert_eq!(
            validate_password_target(full_app.state(), full_app.state(), displayed("pg-entra")).await.unwrap_err().code,
            ErrorCode::InvalidInput
        );
        // Server-side set_password enforcement remains intact too.
        assert_eq!(
            set_password(full_app.state(), full_app.state(), displayed("pg-entra"), Secret::from("pw"))
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );

        let excluded_app = tauri::test::mock_app();
        assert!(excluded_app.manage(crate::commands::localization::AppLanguage::default()));
        assert!(excluded_app.manage(Arc::new(Workspace::open_in(
            &home,
            Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
        ))));
        assert_eq!(
            validate_password_target(excluded_app.state(), excluded_app.state(), displayed("pg-pw"))
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );

        let nodriver_app = tauri::test::mock_app();
        assert!(nodriver_app.manage(crate::commands::localization::AppLanguage::default()));
        assert!(nodriver_app.manage(Arc::new(Workspace::open_in(&home, nodriver_roster))));
        assert_eq!(
            validate_password_target(nodriver_app.state(), nodriver_app.state(), displayed("nodriver-pw"))
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );
        assert_eq!(
            set_password(nodriver_app.state(), nodriver_app.state(), displayed("nodriver-pw"), Secret::from("pw"))
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );

        let _ = std::fs::remove_dir_all(&home);
    }
}

#[cfg(test)]
mod preview_tests {
    use super::*;

    use std::sync::Arc;

    #[test]
    fn preview_checks_structure_and_admission_before_tls_wording() {
        let home = std::env::temp_dir();
        let roster =
            Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap());
        let ws = culprit_workspace::Workspace::open_in(&home, roster);
        for ssh in [false, true] {
            for malformed in ["postgres://", "postgres://fixture.invalid:bad/shop"] {
                let expected =
                    culprit_workspace::Workspace::open_in(&home, Arc::new(culprit_portable_roster::builtin_roster()))
                        .connections()
                        .parse(malformed, None, false)
                        .err()
                        .unwrap();
                let actual = preview_connection(&ws, malformed, None, ssh).err().unwrap();
                assert_eq!(
                    (actual.code, actual.message, actual.hint),
                    (expected.code, expected.message, expected.hint)
                );
            }
            let error =
                preview_connection(&ws, "postgres://fixture.invalid/shop?sslmode=not-a-mode", None, ssh).err().unwrap();
            let excluded = ws.roster().require(&culprit_portable_roster::engine_ids::POSTGRES).err().unwrap();
            assert_eq!(error.message, excluded.message);
            assert_eq!(error.hint, excluded.hint);
        }
    }
}
