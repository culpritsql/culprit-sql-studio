use async_trait::async_trait;
use culprit_auth::{AccessKeyCredential, AccessKeyProvider};
use culprit_blob_s3::{S3Config, fixture_transport};
use culprit_evidence::delivery::mutations::{RecoveryWrite as _, commit_staged};
use culprit_evidence::delivery::recovery::RecoveryRead as _;
use culprit_model::Result;
use std::{sync::Arc, time::Duration};
struct Keys;
#[async_trait]
impl AccessKeyProvider for Keys {
    async fn access_keys(&self) -> Result<AccessKeyCredential> {
        Ok(AccessKeyCredential {
            key_id: "fixture-access-key".into(),
            secret_key: "fixture-secret-key".into(),
            session_token: None,
            expires_at: None,
        })
    }
}
fn config(endpoint: Option<String>) -> S3Config {
    S3Config {
        bucket: "culprit-recovery".into(),
        region: "us-east-1".into(),
        prefix: "pipeline/shard".into(),
        endpoint,
        expected_owner: Some("123456789012".into()),
    }
}
#[tokio::test]
#[ignore = "requires the owned loopback S3 fixture; CULPRIT_TEST_S3_PORT"]
async fn s3_conditional_checkpoint_and_streamed_payload_roundtrip() {
    let port = std::env::var("CULPRIT_TEST_S3_PORT").expect("owned fixture port").parse::<u16>().unwrap();
    let settings = config(Some(format!("http://127.0.0.1:{port}")));
    let transport = fixture_transport(settings, Arc::new(Keys)).await;
    crate::collector_outbox_recovery::verify_recovery_contract(transport).await;
}

#[tokio::test]
#[ignore = "requires the owned S3 and ClickHouse fixtures from dev/smoke-s3.py"]
async fn s3_recovery_clickhouse_delivery_and_restart() {
    use culprit_evidence::delivery::recovery::PayloadObject;
    use culprit_evidence::delivery::recovery::reopen;
    use culprit_native_collector::collector::delivery::{
        object_store::{NativeRecovery, ObjectRecoveryStore},
        sink::{DeliveryAttempt, TelemetrySink, VerificationBudget, dispatch_range, verify},
    };
    use culprit_store_clickhouse::{
        catalog::SchemaCatalog,
        client::{ClickHouseConfig, Credentials},
        deployment::DeploymentAssets,
        ingestion::{ClickHouseIngestor, WritePolicy},
    };
    let s3_port = std::env::var("CULPRIT_TEST_S3_PORT").unwrap().parse::<u16>().unwrap();
    let ch_port = std::env::var("CULPRIT_TEST_CLICKHOUSE_PORT").unwrap().parse::<u16>().unwrap();
    let mut settings = config(Some(format!("http://127.0.0.1:{s3_port}")));
    settings.bucket = "delivery-fixture".into();
    let objects = fixture_transport(settings, Arc::new(Keys)).await;
    let endpoint = format!("http://127.0.0.1:{ch_port}");
    let origin = endpoint.clone();
    tokio::task::spawn_blocking(move || {
        let agent = culprit_http::direct_agent(false, Duration::from_secs(30));
        for sql in DeploymentAssets::new().unwrap().commands {
            let response = agent
                .post(format!("{origin}/"))
                .header("X-ClickHouse-User", "culprit_fixture")
                .header("X-ClickHouse-Key", "owned-fixture-password")
                .query("database", "culprit_fixture")
                .send(format!("/* culprit */ {sql}"))
                .unwrap();
            assert_eq!(response.status().as_u16(), 200);
        }
    })
    .await
    .unwrap();
    let ingestion = Arc::new(
        ClickHouseIngestor::new(
            ClickHouseConfig { endpoint, database: "culprit_fixture".into() },
            Credentials::new("culprit_fixture".into(), "owned-fixture-password".into()).unwrap(),
            WritePolicy::default(),
        )
        .unwrap(),
    );
    let client = ingestion.query_transport();
    let (mut manifest, row) = crate::capture_fixtures::fixture();
    manifest.contract = culprit_evidence::delivery::contract::Contract::new(
        "s3-clickhouse".into(),
        "shard-0".into(),
        client.destination().into(),
        SchemaCatalog::new().unwrap().digest().into(),
    )
    .unwrap();
    manifest.range_id =
        culprit_model::plan::digest(&serde_json::to_vec(&(&manifest.contract, &manifest.capture)).unwrap());
    let store = Arc::new(
        ObjectRecoveryStore::create(NativeRecovery::fixture(), objects.clone(), manifest.contract.clone())
            .await
            .unwrap(),
    );
    let owner = store.acquire().await.unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("native.ndjson");
    let mut bytes = serde_json::to_vec(&row).unwrap();
    bytes.push(b'\n');
    std::fs::write(&path, &bytes).unwrap();
    let payload = PayloadObject::from(&manifest.batches[0]);
    let staged = store.stage(&payload, &path).await.unwrap();
    commit_staged(&*store, &owner, None, Arc::new(manifest.clone()), &[staged]).await.unwrap();
    let range = reopen(store.as_ref(), &manifest.range_id).await.unwrap();
    let sink = culprit_native_collector::collector::analytical::sink::AnalyticalSink::new(
        manifest.contract.clone(),
        store.clone(),
        std::sync::Arc::new(culprit_evidence::analytical::indexes::ProjectionIndexWriter::new(objects.clone())),
        std::sync::Arc::new(
            culprit_store_clickhouse::sink::ClickHouseStore::new(client.clone(), ingestion.clone()).unwrap(),
        ),
        scratch.path(),
        std::sync::Arc::new(culprit_core::evidence::NativePublication),
        culprit_core::evidence::publication_input,
    )
    .unwrap();
    dispatch_range(&sink, &range, &DeliveryAttempt::new(1).unwrap()).await.unwrap();
    let verified = verify(&sink, &range, VerificationBudget::default()).await.unwrap();
    let publication = sink.publish(&verified, &DeliveryAttempt::new(2).unwrap()).await.unwrap();
    assert!(sink.publication_visible(&publication, &range).await.unwrap());
    drop(sink);
    drop(store);
    std::fs::remove_file(path).unwrap();
    let restored = Arc::new(
        ObjectRecoveryStore::open(NativeRecovery::fixture(), objects.clone(), manifest.contract.clone()).await.unwrap(),
    );
    assert_eq!(restored.load(&manifest.range_id).await.unwrap(), manifest);
    let range = reopen(restored.as_ref(), &manifest.range_id).await.unwrap();
    let resumed = culprit_native_collector::collector::analytical::sink::AnalyticalSink::new(
        manifest.contract.clone(),
        restored,
        std::sync::Arc::new(culprit_evidence::analytical::indexes::ProjectionIndexWriter::new(objects)),
        std::sync::Arc::new(culprit_store_clickhouse::sink::ClickHouseStore::new(client, ingestion).unwrap()),
        scratch.path(),
        std::sync::Arc::new(culprit_core::evidence::NativePublication),
        culprit_core::evidence::publication_input,
    )
    .unwrap();
    verify(&resumed, &range, VerificationBudget::default()).await.unwrap();
    assert!(resumed.publication_visible(&publication, &range).await.unwrap());
}
