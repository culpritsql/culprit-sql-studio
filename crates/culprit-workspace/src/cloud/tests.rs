use super::*;
use culprit_cloud::{Cloud, DiscoveryProvider, DiscoveryRequest, DiscoveryResult};
use culprit_model::error::{ErrorCode, Result};
use std::sync::{Arc, Mutex};

const UNJUDGED: &str = "The cloud answered nothing for log writes, so Culprit couldn't judge this part.";

#[derive(Default)]
struct Measurements(Mutex<Vec<(f64, f64)>>);

#[async_trait::async_trait]
impl culprit_cloud::MetricsProvider for Measurements {
    fn name(&self) -> &str {
        "measurements-fixture"
    }
    fn recognizes(&self, _: &CloudConnection) -> bool {
        true
    }
    async fn resolve(&self, _: &CloudConnection) -> Result<serde_json::Value> {
        Ok(serde_json::Value::Null)
    }
    async fn read(&self, _: &serde_json::Value, start: f64, end: f64) -> Result<CloudSignals> {
        use culprit_model::{
            cloud::{CloudProvider, ThrottleEpisode, ThrottleKind},
            format::iso_from_epoch as iso,
            resources::SignalStatus,
        };
        self.0.lock().unwrap().push((start, end));
        let hot = iso(start) == "2020-01-01T14:00:00Z";
        Ok(CloudSignals {
            provider: CloudProvider::Azure,
            service: "fixture".into(),
            resource: "orders".into(),
            tier: None,
            start: iso(start),
            end: iso(end),
            period_seconds: 60,
            series: vec![],
            episodes: if hot {
                vec![ThrottleEpisode {
                    kind: ThrottleKind::CpuLimit,
                    start: iso(start + 60.0),
                    end: iso(start + 240.0),
                    metric: "cpu".into(),
                    worst: 98.0,
                    title: "High CPU".into(),
                    said: "high CPU".into(),
                    detail: "Three hot samples".into(),
                    ongoing: false,
                    status: SignalStatus::Watch,
                }]
            } else {
                vec![]
            },
            summary: String::new(),
            notes: if hot { vec![UNJUDGED.into()] } else { vec![] },
            fetched_at: iso(end),
        })
    }
}

#[tokio::test]
async fn timeline_refresh_and_exact_range_selection_reach_the_metrics_reader() {
    let home = tempfile::tempdir().unwrap();
    let measurements = Arc::new(Measurements::default());
    let ws = crate::Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_cloud_metrics_provider(measurements.clone());
    ws.connections()
        .add(crate::NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.example.test/orders".into(),
            auth: Some(culprit_model::AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    for (hour, refresh, event_count, reads) in
        [(10, false, 0, 1), (10, false, 0, 1), (10, true, 0, 2), (14, false, 1, 3), (14, true, 1, 4), (10, false, 0, 5)]
    {
        let request = crate::EventsRequest {
            start: Some(format!("2020-01-01T{hour}:00:00Z")),
            end: Some(format!("2020-01-01T{}:00:00Z", hour + 1)),
            refresh,
            ..Default::default()
        };
        let result = ws.timeline().events(&ws.connections().select("orders").unwrap(), &request).await.unwrap();
        let notes: Vec<_> = result.notes.iter().map(|note| note.to_string()).collect();
        assert_eq!(notes, vec![UNJUDGED; event_count], "what the cloud couldn't answer is said beside its events");
        assert_eq!(result.events.len(), event_count);
        assert_eq!(measurements.0.lock().unwrap().len(), reads);
    }
}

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
