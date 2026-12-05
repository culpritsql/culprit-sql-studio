use culprit_model::Secret;
use culprit_store_clickhouse::{
    client::{ClickHouseConfig, Credentials, InsertData, QueryTransport},
    ingestion::{ClickHouseIngestor, IngestionTransport, WritePolicy},
};
use std::{io::Write, net::TcpListener, sync::Arc};

fn config(endpoint: String) -> ClickHouseConfig {
    ClickHouseConfig { endpoint, database: "fixture".into() }
}
fn credentials() -> Credentials {
    Credentials::new("fixture-user".into(), "private-header-canary".into()).unwrap()
}
#[tokio::test]
async fn cancelling_an_insert_keeps_its_batch_and_spool_owner_until_http_completion() {
    use culprit_collector_host::analytical::encoding::BatchEncoder;
    use culprit_core::evidence::test_support::Recovery;
    use culprit_evidence::delivery::recovery::reopen;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (observed, received) = tokio::sync::oneshot::channel();
    let (finish, until_finished) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        super::http_fixture::request(&mut socket).unwrap();
        observed.send(()).unwrap();
        until_finished.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    });
    let ingestion = Arc::new(ClickHouseIngestor::new(config(endpoint), credentials(), WritePolicy::default()).unwrap());
    let client = ingestion.query_transport();
    let catalog = Arc::new(culprit_store_clickhouse::catalog::SchemaCatalog::new().unwrap());
    let recovery = Arc::new(Recovery::new(client.destination(), catalog.digest()));
    let range = reopen(recovery.as_ref(), &recovery.manifest.range_id).await.unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let encoder = BatchEncoder::new(
        catalog.clone(),
        recovery.clone(),
        scratch.path(),
        std::sync::Arc::new(culprit_core::evidence::NativePublication),
    )
    .unwrap();
    let batch = Arc::new(encoder.encode(&range, &range.manifest().batches[0].batch_id).await.unwrap());
    let path = batch.path().to_owned();
    let retained = Arc::downgrade(&batch);
    drop(encoder);
    let insert =
        tokio::spawn(async move { ingestion.insert("CulpritResourceSamplesV1", InsertData::Batch(batch)).await });
    received.await.unwrap();
    insert.abort();
    assert!(insert.await.unwrap_err().is_cancelled());
    assert!(retained.upgrade().is_some() && path.exists());
    assert!(
        BatchEncoder::new(
            catalog.clone(),
            recovery.clone(),
            scratch.path(),
            std::sync::Arc::new(culprit_core::evidence::NativePublication)
        )
        .is_err(),
        "an unfinished upload still owns its scratch directory"
    );
    finish.send(()).unwrap();
    worker.join().unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while retained.upgrade().is_some() || path.exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!path.exists());
    culprit_collector_host::analytical::test_support::released_spool(catalog, recovery, scratch.path()).await;
}
