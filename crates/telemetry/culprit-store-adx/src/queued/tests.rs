use super::{MAX_PARALLEL_DELIVERIES, QueuedDispatcher, Resources, http, ingestion_endpoint};
use crate::{authentication::TokenProvider, client::AdxConfig};
use async_trait::async_trait;
use culprit_evidence::delivery::sign_in::SignIn;
use culprit_model::{
    Error, ErrorCode, Result,
    error::{FailureClass, HttpFailure},
};
use serde_json::{Value, json};
use std::{
    io::Write,
    net::{Ipv4Addr, TcpListener},
    sync::{Arc, Mutex as StdMutex, atomic::AtomicUsize},
};
use tokio::sync::{Mutex, Semaphore};

struct Tokens(StdMutex<Vec<String>>);
#[async_trait]
impl TokenProvider for Tokens {
    async fn bearer_token(&self, resource: &str) -> Result<culprit_model::Secret> {
        self.0.lock().unwrap().push(resource.into());
        Ok("synthetic-bearer-canary".into())
    }
}
struct SignedOut;
#[async_trait]
impl TokenProvider for SignedOut {
    async fn bearer_token(&self, _: &str) -> Result<culprit_model::Secret> {
        Err(Error::new(ErrorCode::AuthFailed, "no token"))
    }
}
#[tokio::test]
async fn a_failed_sign_in_is_an_outage_of_the_warehouse_that_names_its_reason() {
    // Nothing listens there, and nothing is sent.
    let service = http::Service::fixture("http://127.0.0.1:1".into(), Arc::new(SignedOut));
    let error = service.execute(|_, _, _| Ok(())).await.unwrap_err();
    assert_eq!((SignIn::of(&error), error.message.as_str()), (Some(SignIn::Warehouse), "no token"));
}
fn query() -> AdxConfig {
    AdxConfig { endpoint: "https://cluster.westeurope.kusto.windows.net".into(), database: "db".into() }
}
fn table(columns: &[&str], rows: Value) -> Value {
    json!({"Tables":[{"Columns":columns.iter().map(|name|json!({"ColumnName":name,"DataType":"String"})).collect::<Vec<_>>(),"Rows":rows}]})
}
fn locations() -> Value {
    table(
        &["ResourceTypeName", "StorageRoot"],
        json!([
            [
                "TempStorage",
                "https://fixturestore.blob.core.windows.net/tempstorage?se=2099-01-01T00%3A00%3A00Z&sig=synthetic-sas-canary"
            ],
            [
                "SecuredReadyForAggregationQueue",
                "https://fixturestore.queue.core.windows.net/readyforaggregation-secured?se=2099-01-01T00:00:00Z&sig=synthetic-sas-canary"
            ]
        ]),
    )
}
fn identity() -> Value {
    table(&["AuthorizationContext"], json!([["synthetic-identity-canary"]]))
}
fn resources() -> Resources {
    Resources::parse(&serde_json::to_vec(&locations()).unwrap(), &serde_json::to_vec(&identity()).unwrap()).unwrap()
}
fn dispatcher(origin: &str) -> QueuedDispatcher {
    let mut resources = resources();
    // Loopback replaces only already-validated synthetic locations; production parsing never permits it.
    for resource in resources.containers.iter_mut().chain(&mut resources.queues) {
        resource.origin = origin.into();
    }
    QueuedDispatcher {
        database: "db".into(),
        service: http::Service::fixture(origin.into(), Arc::new(Tokens(StdMutex::new(vec![])))),
        resources: Mutex::new(Some(Arc::new(resources))),
        next_resource: AtomicUsize::new(0),
        deliveries: Arc::new(Semaphore::new(MAX_PARALLEL_DELIVERIES)),
    }
}
struct Server {
    origin: String,
    requests: Arc<StdMutex<Vec<Vec<u8>>>>,
    join: std::thread::JoinHandle<()>,
}
fn server(replies: Vec<(u16, String)>) -> Server {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let requests = Arc::new(StdMutex::new(vec![]));
    let seen = requests.clone();
    let join = std::thread::spawn(move || {
        for (status, body) in replies {
            let (mut socket, _) = listener.accept().unwrap();
            seen.lock().unwrap().push(crate::http_fixture::request(&mut socket).unwrap());
            write!(
                socket,
                "HTTP/1.1 {status} Test\r\nRetry-After: 23\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    Server { origin, requests, join }
}

#[test]
fn queued_delivery_uses_the_ingestion_endpoint_and_validates_before_acquiring_credentials() {
    assert_eq!(ingestion_endpoint(&query(), None).unwrap(), "https://ingest-cluster.westeurope.kusto.windows.net");
    assert_eq!(
        ingestion_endpoint(&query(), Some("https://ingest-alias.kusto.windows.net/")).unwrap(),
        "https://ingest-alias.kusto.windows.net"
    );
    for endpoint in [
        "http://cluster.kusto.windows.net",
        "https://x.kusto.windows.net@attacker.example",
        "https://cluster.kusto.windows.net/path",
        "https://cluster.kusto.windows.net?secret=canary",
    ] {
        assert!(ingestion_endpoint(&query(), Some(endpoint)).is_err());
    }
    let mut invalid = query();
    invalid.database = String::new();
    assert!(ingestion_endpoint(&invalid, None).is_err());
}

#[test]
fn metadata_requires_complete_typed_resources_and_cannot_send_sas_credentials_to_untrusted_hosts() {
    let valid = identity().to_string();
    for location in [
        "http://fixturestore.blob.core.windows.net/tempstorage?se=2099-01-01T00:00:00Z&sig=secret",
        "https://fixturestore.blob.core.windows.net.attacker.example/tempstorage?se=2099-01-01T00:00:00Z&sig=secret",
        "https://fixturestore.blob.core.windows.net@attacker.example/tempstorage?se=2099-01-01T00:00:00Z&sig=secret",
        "https://fixturestore.blob.core.windows.net/tempstorage/../outside?se=2099-01-01T00:00:00Z&sig=secret",
        "https://fixturestore.blob.core.windows.net/tempstorage?se=2000-01-01T00:00:00Z&sig=secret",
        "https://fixturestore.blob.core.windows.net/tempstorage?sig=secret",
        "https://fixturestore.blob.core.windows.net/tempstorage?se=2099-01-01T00:00:00Z",
        "https://fixturestore.blob.core.windows.net/tempstorage?se=2099-01-01T00:00:00Z&se=2099-01-01T00:00:00Z&sig=secret",
        "https://fixturestore.blob.core.windows.net:443/tempstorage?se=2099-01-01T00:00:00Z&sig=secret",
    ] {
        let mut metadata = locations();
        metadata["Tables"][0]["Rows"][0][1] = json!(location);
        assert!(Resources::parse(metadata.to_string().as_bytes(), valid.as_bytes()).is_err(), "{location}");
    }
    for metadata in
        [json!({}), json!({"error":{"message":"secret"}}), table(&["ResourceTypeName", "StorageRoot"], json!([]))]
    {
        assert!(Resources::parse(metadata.to_string().as_bytes(), valid.as_bytes()).is_err());
    }
    let metadata = locations().to_string();
    for identity in [
        json!({}),
        table(&["AuthorizationContext"], json!([])),
        table(&["AuthorizationContext"], json!([[""]])),
        table(&["AuthorizationContext"], json!([["one"], ["two"]])),
    ] {
        assert!(Resources::parse(metadata.as_bytes(), identity.to_string().as_bytes()).is_err());
    }
    let valid_resources = resources();
    assert!(valid_resources.usable());
    valid_resources.invalidate();
    assert!(!valid_resources.usable());
    let mut near_expiry = locations();
    near_expiry["Tables"][0]["Rows"][0][1] = json!(format!(
        "https://fixturestore.blob.core.windows.net/tempstorage?se={}&sig=synthetic",
        (chrono::Utc::now() + chrono::Duration::minutes(5)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    ));
    assert!(Resources::parse(near_expiry.to_string().as_bytes(), valid.as_bytes()).is_err());
    let mut duplicate_tables = locations();
    duplicate_tables["Tables"].as_array_mut().unwrap().push(locations()["Tables"][0].clone());
    assert!(Resources::parse(duplicate_tables.to_string().as_bytes(), valid.as_bytes()).is_err());
    assert!(Resources::parse(&vec![b' '; 65537], valid.as_bytes()).is_err());
}

#[tokio::test]
async fn rejected_resource_discovery_stops_before_upload_without_exposing_service_secrets() {
    for (status, failure) in http_failures() {
        let fixture = server(vec![(status, "synthetic-sas-canary".into())]);
        let queued = dispatcher(&fixture.origin);
        *queued.resources.lock().await = None;
        let error = queued.resources().await.err().unwrap();
        assert_http_failure(&error, failure);
        let refused = failure == HttpFailure::Authentication;
        assert_eq!(SignIn::of(&error), refused.then_some(SignIn::Warehouse), "{status}");
        assert!(queued.resources.lock().await.is_none());
        fixture.join.join().unwrap();
        assert_eq!(fixture.requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn service_resources_are_cached_and_refreshed_after_expiry_or_an_ambiguous_delivery() {
    let replies = (0..3).flat_map(|_| [(200, locations().to_string()), (200, identity().to_string())]).collect();
    let server = server(replies);
    let tokens = Arc::new(Tokens(StdMutex::new(vec![])));
    let mut dispatcher = dispatcher(&server.origin);
    dispatcher.service = http::Service::fixture(server.origin.clone(), tokens.clone());
    *dispatcher.resources.lock().await = None;
    let first = dispatcher.resources().await.unwrap();
    assert!(Arc::ptr_eq(&first, &dispatcher.resources().await.unwrap()));
    first.invalidate();
    let second = dispatcher.resources().await.unwrap();
    assert!(!Arc::ptr_eq(&first, &second));
    tokio::time::advance(std::time::Duration::from_secs(6 * 60)).await;
    dispatcher.resources().await.unwrap();
    server.join.join().unwrap();
    assert_eq!(tokens.0.lock().unwrap().as_slice(), ["https://kusto.kusto.windows.net"; 3]);
    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 6);
    for request in requests.iter() {
        let text = String::from_utf8_lossy(request).to_ascii_lowercase();
        assert!(text.starts_with("post /v1/rest/mgmt "));
        assert!(text.contains("authorization: bearer synthetic-bearer-canary"));
        assert!(!text.contains("x-ms-readonly"));
    }
}

fn http_failures() -> [(u16, HttpFailure); 4] {
    [
        (401, HttpFailure::Authentication),
        (403, HttpFailure::Authentication),
        (429, HttpFailure::Throttled { retry_after_seconds: Some(23) }),
        (503, HttpFailure::Server),
    ]
}

fn assert_http_failure(error: &culprit_model::Error, failure: HttpFailure) {
    assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(failure)));
    assert!(!format!("{error:?}").contains("synthetic-sas-canary"));
}

#[test]
fn metadata_http_rejections_retain_the_class() {
    for (status, failure) in http_failures() {
        let fixture = server(vec![(status, "synthetic-sas-canary".into())]);
        let error = http::discover(&fixture.origin, false).err().unwrap();
        assert_http_failure(&error, failure);
        fixture.join.join().unwrap();
        let requests = fixture.requests.lock().unwrap();
        assert!(String::from_utf8_lossy(&requests[0]).starts_with("GET /v1/rest/auth/metadata "));
    }
}
