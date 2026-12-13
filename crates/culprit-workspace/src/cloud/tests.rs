use super::*;
use culprit_cloud::{Cloud, DiscoveryProvider, DiscoveryRequest, DiscoveryResult};
use culprit_model::error::{ErrorCode, Result};
use std::sync::{Arc, Mutex};

#[test]
fn cloud_failure_notes_keep_only_complete_static_messages() {
    let source = message!("engine.cloud.timeout");
    let hint = message!("engine.cloud.timeout_hint");
    let error = Error::new(ErrorCode::Timeout, source.clone()).with_hint(hint.clone());
    let note = unavailable(&error);
    assert_eq!(note, message!("engine.events.cloud_unavailable_hint", error = source, hint = hint));
    let de = culprit_model::i18n::scope("de", || note.render());
    assert_ne!(de, note.render());

    let private = "private-cloud-response-146";
    let class = message!("common.error.database.permission");
    let expected = message!("engine.events.cloud_unavailable", error = class);
    for input in [
        Message::from(private),
        Message::catalog(private, &[]),
        message!("engine.cloud.azure.monitor_failed", error = private),
        Message::paragraph(vec![message!("engine.cloud.timeout"), Message::from(private)]),
    ] {
        let failure = Error::new(ErrorCode::PermissionDenied, input.clone()).with_hint(input);
        let note = unavailable(&failure);
        assert_eq!(note, expected);
        assert!(!serde_json::to_string(&note).unwrap().contains(private));
    }
}

fn connection(host: &str) -> CloudConnection {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    metadata(roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap(), "fixture", host, Some("fixture"))
}
#[test]
fn builtin_metric_registration_follows_compiled_capabilities_without_credentials_or_network() {
    let services = services();
    assert_eq!(services.recognizes(&connection("fixture.postgres.database.azure.com")), cfg!(feature = "auth-azure"));
    assert_eq!(
        services.recognizes(&connection("fixture.abc.eu-central-1.rds.amazonaws.com")),
        cfg!(feature = "auth-aws")
    );
    assert!(!services.recognizes(&connection("ordinary-database.invalid")));
}
#[cfg(not(feature = "auth-azure"))]
#[tokio::test]
async fn disabled_azure_discovery_is_explicitly_unavailable_without_builtin_authentication() {
    let directory = tempfile::tempdir().unwrap();
    let workspace =
        crate::Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let error = workspace.connections().discover_azure(&[]).await.err().unwrap();
    assert_eq!(error.code, culprit_model::error::ErrorCode::Unsupported);
}
#[cfg(not(feature = "auth-aws"))]
#[tokio::test]
async fn disabled_aws_discovery_is_explicitly_unavailable_without_builtin_authentication() {
    let directory = tempfile::tempdir().unwrap();
    let workspace =
        crate::Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let error = workspace.connections().discover_aws(&[], &[]).await.err().unwrap();
    assert_eq!(error.code, culprit_model::error::ErrorCode::Unsupported);
}
struct Discovery {
    cloud: Cloud,
    requests: Arc<Mutex<Vec<Cloud>>>,
}
#[async_trait::async_trait]
impl DiscoveryProvider for Discovery {
    fn cloud(&self) -> Cloud {
        self.cloud
    }
    async fn discover(&self, request: &DiscoveryRequest) -> Result<DiscoveryResult> {
        assert!(request.terms.is_empty());
        self.requests.lock().unwrap().push(self.cloud);
        Ok(DiscoveryResult { warnings: vec!["owned discovery response".into()], ..Default::default() })
    }
}
#[tokio::test]
async fn injected_discovery_uses_the_existing_workspace_api_with_or_without_builtins() {
    let directory = tempfile::tempdir().unwrap();
    let requests = Arc::new(Mutex::new(vec![]));
    let workspace =
        crate::Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_discovery_provider(Arc::new(Discovery { cloud: Cloud::Azure, requests: requests.clone() }))
            .with_discovery_provider(Arc::new(Discovery { cloud: Cloud::Aws, requests: requests.clone() }));
    assert_eq!(workspace.connections().discover_azure(&[]).await.unwrap().warnings, ["owned discovery response"]);
    assert_eq!(workspace.connections().discover_aws(&[], &[]).await.unwrap().warnings, ["owned discovery response"]);
    assert_eq!(*requests.lock().unwrap(), [Cloud::Azure, Cloud::Aws]);
}

#[test]
fn revoked_cloud_read_cannot_replace_the_cache() {
    let home = tempfile::tempdir().unwrap();
    let ws = crate::Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    ws.connections()
        .add(crate::NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.example.test/orders".into(),
            auth: Some(culprit_model::AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let route = ws.connections().agent_route("orders").unwrap();
    let directory = ws.paths().reports_dir(&route.stored.id);
    let routes = ws.connections().durable_routes();
    let cache = Cache { directory: &directory, routes: &routes, route: &route };
    cache.write(b"previous measurements");
    assert_eq!(cache.read().unwrap(), b"previous measurements");

    ws.set_agent_access("orders", crate::AgentAccess::Off).unwrap();
    cache.write(b"late measurements");
    assert_eq!(cache.read().unwrap(), b"previous measurements");
}
