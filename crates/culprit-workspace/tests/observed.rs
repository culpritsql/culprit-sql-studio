/// Admit the same saved route as a real password-authenticated provider. Tests
/// keep credentials in the workspace's private in-memory store.
pub(crate) fn fixture_reader(name: &str, engine: &culprit_core::EngineId) -> culprit_workspace::NewConnection {
    culprit_workspace::NewConnection {
        name: name.into(),
        input: format!("{}://reader@fixture.invalid/shop", engine.as_str()).into(),
        auth: Some(culprit_core::AuthKind::PASSWORD),
        password: Some("fixture-reader".into()),
        environment: culprit_core::Environment::Local,
        ..Default::default()
    }
}

pub(crate) async fn run<T>(
    workspace: &culprit_workspace::Workspace,
    kind: culprit_core::ProviderReadKind,
    start: impl std::ops::AsyncFnOnce(
        culprit_core::ProviderOperationObservation,
    ) -> culprit_core::Result<culprit_core::ProviderCall<T>>,
) -> culprit_core::Result<T> {
    let owner = workspace.begin_provider_read(kind)?;
    let result = start(owner.operation()?).await;
    owner.finish_call(result).into_result()
}
