//! Desktop connections capability; native work remains with the existing Workspace owner.
use super::localization::AppLang;
use super::operation_error::{DesktopAttempt, DesktopError, DesktopResult};
use super::workspace::{LocalizedWorkspace, Ws, blocking_workspace};
use crate::requests;
use culprit_core::Result;
use culprit_core::Secret;
use culprit_workspace::SshConfig;
use culprit_workspace::{
    ConnectionInfo, ConnectionSettings, ImportCandidate, ImportRequest, ImportSource, NewConnection, ParsedConnection,
    SkippedImport,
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
pub(crate) async fn connections(ws: Ws<'_>, lang: AppLang<'_>) -> Result<Vec<ConnectionInfo>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().list()).await
}
#[tauri::command]
pub(crate) fn parse_connection(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    input: Secret,
    engine: Option<culprit_core::EngineId>,
    ssh: Option<bool>,
) -> Result<ParsedConnection> {
    lang.current().run(|| preview_connection(&ws, input.expose_secret(), engine, ssh.unwrap_or(false)))
}

fn preview_connection(
    ws: &culprit_workspace::Workspace,
    input: &str,
    engine: Option<culprit_core::EngineId>,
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
        .run_async(async {
            let reject = DesktopError::for_call(asked_for);
            let observation = ws.begin_provider_read(culprit_core::ProviderReadKind::Probe).map_err(reject)?;
            let operation = observation.operation().map_err(reject)?;
            let result = tests.0.run(window.label(), &request_id, ws.connections().test_draft(&input, operation)).await;
            let attempt = culprit_workspace::project_probe_attempt_in(observation.finish_call(result), ws.roster())
                .map_err(reject)?;
            DesktopAttempt::probe(attempt, asked_for, ws.roster()).map_err(reject)
        })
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
    name: String,
    ssh: Option<SshConfig>,
    request_id: String,
    asked_for: Option<bool>,
) -> DesktopResult<DesktopAttempt> {
    let LocalizedWorkspace { ws, language } = context;
    language
        .run_async(async {
            let reject = DesktopError::for_call(asked_for);
            let observation = ws.begin_provider_read(culprit_core::ProviderReadKind::Probe).map_err(reject)?;
            let operation = observation.operation().map_err(reject)?;
            let result =
                tests.0.run(window.label(), &request_id, ws.connections().test_ssh(&name, ssh, operation)).await;
            let attempt = culprit_workspace::project_probe_attempt_in(observation.finish_call(result), ws.roster())
                .map_err(reject)?;
            DesktopAttempt::probe(attempt, asked_for, ws.roster()).map_err(reject)
        })
        .await
}
#[tauri::command]
pub(crate) async fn set_ssh(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    ssh: Option<SshConfig>,
) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().set_ssh(&name, ssh)).await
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
    name: String,
) -> Result<()> {
    let removal =
        blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().remove(&name)).await?;
    if let Some(warning) = removal.warning {
        app.dialog().message(warning).kind(MessageDialogKind::Warning).show(|_| {});
    }
    removal.report_retirement
}
#[tauri::command]
pub(crate) async fn set_connection_settings(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    settings: ConnectionSettings,
) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().set_settings(&name, &settings))
        .await
}
#[tauri::command]
pub(crate) async fn test_connection_settings(
    context: LocalizedWorkspace<'_>,
    window: tauri::WebviewWindow,
    tests: State<'_, ConnectionTests>,
    name: String,
    settings: ConnectionSettings,
    request_id: String,
    asked_for: Option<bool>,
) -> DesktopResult<DesktopAttempt> {
    let LocalizedWorkspace { ws, language } = context;
    language
        .run_async(async {
            let reject = DesktopError::for_call(asked_for);
            let observation = ws.begin_provider_read(culprit_core::ProviderReadKind::Probe).map_err(reject)?;
            let operation = observation.operation().map_err(reject)?;
            let result = tests
                .0
                .run(window.label(), &request_id, ws.connections().test_settings(&name, &settings, operation))
                .await;
            let result = match result {
                Err(error) if error.code == culprit_core::ErrorCode::NotFound => return Err(reject(error)),
                other => other,
            };
            let attempt = culprit_workspace::project_probe_attempt_in(observation.finish_call(result), ws.roster())
                .map_err(reject)?;
            DesktopAttempt::probe(attempt, asked_for, ws.roster()).map_err(reject)
        })
        .await
}
#[tauri::command]
pub(crate) async fn rename_connection(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    old: String,
    new: String,
) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().rename(&old, &new)).await
}
#[tauri::command]
pub(crate) async fn validate_password_target(ws: Ws<'_>, lang: AppLang<'_>, name: String) -> Result<()> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().validate_password_target(&name))
        .await
}
#[tauri::command]
pub(crate) async fn set_password(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    password: Secret,
) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().set_password(&name, &password))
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
    items: Vec<ImportRequest>,
) -> Result<Vec<ConnectionInfo>> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| ws.connections().save_reviewed_imports(&items))
        .await
}
#[tauri::command]
pub(crate) async fn set_query_log(
    ws: Ws<'_>,
    lang: AppLang<'_>,
    name: String,
    path: Option<String>,
) -> Result<ConnectionInfo> {
    blocking_workspace(ws.inner().clone(), lang.current(), move |ws| {
        ws.connections().set_query_log(&name, path.as_deref().map(std::path::Path::new))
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
    use super::*;

    use culprit_portable_roster::builtin_roster;
    use culprit_workspace::Workspace;
    use std::sync::Arc;
    use tauri::Manager;

    #[tokio::test]
    async fn connection_list_keeps_the_legacy_reply_and_refuses_an_excluded_engine() {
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
            Arc::new(culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::SQLITE]).unwrap()),
        ));
        assert!(app.manage(excluded));
        let error = connections(app.state(), app.state()).await.unwrap_err();
        std::fs::remove_dir_all(&home).unwrap();
        assert_eq!(error.message, "Can't tell which database engine this is");
        assert_eq!(error.hint.as_deref(), Some("postgres"));
    }

    #[tokio::test]
    async fn validate_password_target_refuses_missing_excluded_missing_driver_and_non_password_targets() {
        use culprit_core::{AuthKind, EngineId, ErrorCode, Roster, engine_ids};
        use culprit_workspace::{ProviderConstructionPolicy, ProviderRegistration};

        static NO_DRIVER_ID: EngineId = EngineId::from_static("fixture-desktop-pw-nodriver");
        static NO_DRIVER_PROFILE: std::sync::OnceLock<&'static culprit_core::Profile> = std::sync::OnceLock::new();
        let nodriver_profile = *NO_DRIVER_PROFILE.get_or_init(|| {
            let base = builtin_roster().require(&engine_ids::POSTGRES).unwrap().spec();
            Box::leak(Box::new(culprit_core::Profile {
                id: &NO_DRIVER_ID,
                debug_name: "FixtureDesktopPwNoDriver",
                products: base.products,
                connection: base.connection,
                plan: base.plan,
                grammar: base.grammar,
                wire_sql_syntax: base.wire_sql_syntax,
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
                    Arc::new(|_, _| Err(culprit_core::Error::internal("seeder factory"))),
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

        let full_app = tauri::test::mock_app();
        assert!(full_app.manage(crate::commands::localization::AppLanguage::default()));
        assert!(full_app.manage(full.clone()));
        assert!(validate_password_target(full_app.state(), full_app.state(), "pg-pw".into()).await.is_ok());
        assert_eq!(
            validate_password_target(full_app.state(), full_app.state(), "missing".into()).await.unwrap_err().code,
            ErrorCode::NotFound
        );
        assert_eq!(
            validate_password_target(full_app.state(), full_app.state(), "pg-entra".into()).await.unwrap_err().code,
            ErrorCode::InvalidInput
        );
        // Server-side set_password enforcement remains intact too.
        assert_eq!(
            set_password(full_app.state(), full_app.state(), "pg-entra".into(), Secret::from("pw"))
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
            validate_password_target(excluded_app.state(), excluded_app.state(), "pg-pw".into())
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );

        let nodriver_app = tauri::test::mock_app();
        assert!(nodriver_app.manage(crate::commands::localization::AppLanguage::default()));
        assert!(nodriver_app.manage(Arc::new(Workspace::open_in(&home, nodriver_roster))));
        assert_eq!(
            validate_password_target(nodriver_app.state(), nodriver_app.state(), "nodriver-pw".into())
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );
        assert_eq!(
            set_password(nodriver_app.state(), nodriver_app.state(), "nodriver-pw".into(), Secret::from("pw"))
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
        let roster = Arc::new(culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::SQLITE]).unwrap());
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
            let excluded = ws.roster().require(&culprit_core::engine_ids::POSTGRES).err().unwrap();
            assert_eq!(error.message, excluded.message);
            assert_eq!(error.hint, excluded.hint);
        }
    }
}
