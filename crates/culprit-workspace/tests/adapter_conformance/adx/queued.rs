use super::test_support::{Queries, Reply, returned};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use culprit_evidence::analytical::test_support::Blobs;
use culprit_evidence::delivery::recovery::reopen;
use culprit_model::{
    Result,
    error::{FailureClass, HttpFailure},
};
use culprit_native_collector::collector::{
    analytical::encoding::BatchEncoder,
    delivery::sink::{DeliveryAttempt, TelemetrySink, VerificationBudget, dispatch_range, verify},
};
use culprit_store_adx::{
    authentication::TokenProvider,
    catalog::SchemaCatalog,
    ingestion::{IngestionBatch, IngestionTransport},
    queued::QueuedDispatcher,
};
use serde_json::{Value, json};
use std::{
    io::Write,
    net::{Ipv4Addr, TcpListener},
    sync::{Arc, Mutex as StdMutex},
};

struct Tokens(StdMutex<Vec<String>>);
#[async_trait]
impl TokenProvider for Tokens {
    async fn bearer_token(&self, resource: &str) -> Result<culprit_model::Secret> {
        self.0.lock().unwrap().push(resource.into());
        Ok("synthetic-bearer-canary".into())
    }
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
fn dispatcher(origin: &str) -> QueuedDispatcher {
    QueuedDispatcher::fixture(
        origin,
        &serde_json::to_vec(&locations()).unwrap(),
        &serde_json::to_vec(&identity()).unwrap(),
        Arc::new(Tokens(StdMutex::new(vec![]))),
    )
    .unwrap()
}
pub(super) struct Server {
    pub(super) origin: String,
    requests: Arc<StdMutex<Vec<Vec<u8>>>>,
    pub(super) join: std::thread::JoinHandle<()>,
}
pub(super) fn server(replies: Vec<(u16, String)>) -> Server {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let requests = Arc::new(StdMutex::new(vec![]));
    let seen = requests.clone();
    let join = std::thread::spawn(move || {
        for (status, body) in replies {
            let (mut socket, _) = listener.accept().unwrap();
            seen.lock().unwrap().push(crate::adapter_conformance::http_fixture::request(&mut socket).unwrap());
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
fn body(request: &[u8]) -> &[u8] {
    let start = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    &request[start..]
}
fn queued_message(request: &[u8]) -> Value {
    let text = std::str::from_utf8(body(request)).unwrap();
    let text = text
        .strip_prefix("<QueueMessage><MessageText>")
        .unwrap()
        .strip_suffix("</MessageText></QueueMessage>")
        .unwrap();
    serde_json::from_slice(&STANDARD.decode(text).unwrap()).unwrap()
}

#[tokio::test]
async fn queued_batches_and_publication_share_exact_readback_and_never_trust_queue_acceptance() {
    let server = server(vec![(201, String::new()); 4]);
    let queued = Arc::new(dispatcher(&server.origin));
    let scratch = tempfile::tempdir().unwrap();
    let catalog = SchemaCatalog::new().unwrap();
    let recovery = Arc::new(crate::adapter_conformance::sample_recovery("adx:test", catalog.digest()));
    let range = reopen(recovery.as_ref(), &recovery.manifest.range_id).await.unwrap();
    let queries = Arc::new(Queries::default());
    let sink = culprit_native_collector::collector::analytical::sink::AnalyticalSink::new(
        range.manifest().contract.clone(),
        recovery,
        std::sync::Arc::new(culprit_evidence::analytical::indexes::ProjectionIndexWriter::new(Arc::new(
            Blobs::default(),
        ))),
        std::sync::Arc::new(culprit_store_adx::sink::AdxStore::new(queries.clone(), queued).unwrap()),
        scratch.path(),
        std::sync::Arc::new(culprit_core::evidence::NativePublication),
        culprit_core::evidence::publication_input,
    )
    .unwrap();
    let attempt = DeliveryAttempt::new(1).unwrap();
    dispatch_range(&sink, &range, &attempt).await.unwrap();
    assert_eq!(server.requests.lock().unwrap().len(), 2);
    queries.replies.lock().unwrap().extend([Reply::Audit(0), Reply::Rows(vec![])]);
    assert!(verify(&sink, &range, VerificationBudget::default()).await.is_err());
    assert_eq!(server.requests.lock().unwrap().len(), 2);
    let row: Value = serde_json::from_slice(body(&server.requests.lock().unwrap()[0])).unwrap();
    let schema = catalog.get(range.manifest().batches[0].stream).unwrap();
    queries.replies.lock().unwrap().extend([Reply::Audit(0), Reply::Rows(vec![returned(schema, &row)])]);
    let verified = verify(&sink, &range, VerificationBudget::default()).await.unwrap();
    let publication = sink.publish(&verified, &attempt).await.unwrap();
    queries.replies.lock().unwrap().push_back(Reply::Rows(vec![]));
    assert!(!sink.publication_visible(&publication, &range).await.unwrap());
    let control: Value = serde_json::from_slice(body(&server.requests.lock().unwrap()[2])).unwrap();
    queries.replies.lock().unwrap().push_back(Reply::Rows(vec![returned(catalog.publication(), &control)]));
    assert!(sink.publication_visible(&publication, &range).await.unwrap());
    server.join.join().unwrap();
    let requests = server.requests.lock().unwrap();
    for (upload, submission) in [(0, 1), (2, 3)] {
        let headers = String::from_utf8_lossy(&requests[upload]).to_ascii_lowercase();
        assert!(headers.starts_with("put /tempstorage/ready/culprit"));
        assert!(!headers.contains("authorization:"));
        let headers = String::from_utf8_lossy(&requests[submission]).to_ascii_lowercase();
        assert!(headers.starts_with("post /readyforaggregation-secured/messages?"));
        assert!(!headers.contains("authorization:"));
        for request in [&requests[upload], &requests[submission]] {
            let text = String::from_utf8_lossy(request);
            let date = text.lines().find_map(|line| line.strip_prefix("x-ms-date: ")).unwrap();
            chrono::DateTime::parse_from_rfc2822(date).unwrap();
        }
        let message = queued_message(&requests[submission]);
        assert_eq!(message["RawDataSize"], body(&requests[upload]).len());
        assert_eq!(message["FlushImmediately"], false);
        assert_eq!(message["RetainBlobOnSuccess"], false);
        assert_eq!(message["AdditionalProperties"]["authorizationContext"], "synthetic-identity-canary");
        assert_eq!(message["AdditionalProperties"]["format"], "json");
        assert_eq!(
            message["AdditionalProperties"]["mappingReference"],
            format!("{}Mapping", message["TableName"].as_str().unwrap())
        );
    }
    assert_eq!(queued_message(&requests[3])["TableName"], "CulpritPublishedRangesV1");
}

#[tokio::test]
async fn a_failed_upload_never_enqueues_and_a_failed_enqueue_invalidates_its_resource_cache() {
    for (status, failure) in http_failures() {
        for replies in [
            vec![(status, "synthetic-sas-canary".into())],
            vec![(201, String::new()), (status, "synthetic-sas-canary".into())],
        ] {
            let count = replies.len();
            let server = server(replies);
            let queued = dispatcher(&server.origin);
            let scratch = tempfile::tempdir().unwrap();
            let catalog = Arc::new(SchemaCatalog::new().unwrap());
            let recovery = Arc::new(crate::adapter_conformance::sample_recovery("adx:test", catalog.digest()));
            let range = reopen(recovery.as_ref(), &recovery.manifest.range_id).await.unwrap();
            let encoder = BatchEncoder::new(
                catalog,
                recovery,
                scratch.path(),
                std::sync::Arc::new(culprit_core::evidence::NativePublication),
            )
            .unwrap();
            let encoded = Arc::new(encoder.encode(&range, &range.manifest().batches[0].batch_id).await.unwrap());
            let batch = Arc::new(IngestionBatch::encoded(&range, &DeliveryAttempt::new(1).unwrap(), encoded).unwrap());
            let error = queued.submit(batch).await.unwrap_err();
            assert_http_failure(&error, failure);
            assert!(!queued.fixture_cache_usable().await);
            server.join.join().unwrap();
            assert_eq!(server.requests.lock().unwrap().len(), count);
            assert_eq!(queued.fixture_pending_deliveries(), 0);
        }
    }
}

#[tokio::test]
async fn cancellation_keeps_the_native_upload_owner_and_batch_until_queue_completion() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let (mut upload, _) = listener.accept().unwrap();
        crate::adapter_conformance::http_fixture::request(&mut upload).unwrap();
        write!(upload, "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        let (mut queue, _) = listener.accept().unwrap();
        crate::adapter_conformance::http_fixture::request(&mut queue).unwrap();
        started_tx.send(()).unwrap();
        release_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        write!(queue, "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    });
    let queued = Arc::new(dispatcher(&origin));
    let scratch = tempfile::tempdir().unwrap();
    let catalog = Arc::new(SchemaCatalog::new().unwrap());
    let recovery = Arc::new(crate::adapter_conformance::sample_recovery("adx:test", catalog.digest()));
    let range = reopen(recovery.as_ref(), &recovery.manifest.range_id).await.unwrap();
    let encoder = BatchEncoder::new(
        catalog,
        recovery,
        scratch.path(),
        std::sync::Arc::new(culprit_core::evidence::NativePublication),
    )
    .unwrap();
    let encoded = Arc::new(encoder.encode(&range, &range.manifest().batches[0].batch_id).await.unwrap());
    let held = Arc::downgrade(&encoded);
    let batch = Arc::new(IngestionBatch::encoded(&range, &DeliveryAttempt::new(1).unwrap(), encoded).unwrap());
    let dispatcher = queued.clone();
    let task = tokio::spawn(async move { dispatcher.submit(batch).await });
    started_rx.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(held.upgrade().is_some());
    assert_eq!(queued.fixture_pending_deliveries(), 1);
    release_tx.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while held.upgrade().is_some() || queued.fixture_pending_deliveries() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    server.join().unwrap();
}

fn http_failures() -> [(u16, HttpFailure); 4] {
    [
        (401, HttpFailure::Authentication),
        (403, HttpFailure::Authentication),
        (429, HttpFailure::Throttled { retry_after_seconds: Some(23) }),
        (503, HttpFailure::Server),
    ]
}

fn assert_http_failure(error: &culprit_model::error::Error, failure: HttpFailure) {
    assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(failure)));
    assert!(!format!("{error:?}").contains("synthetic-sas-canary"));
}
