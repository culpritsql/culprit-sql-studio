//! A pinned read view holds committed undo history on the nonce-owned test server.
use super::*;
use mysql_async::prelude::Queryable;

#[tokio::test]
#[ignore = "requires the nonce-owned standalone MySQL or MariaDB fixture"]
async fn a_pinned_read_view_grows_undo_history_past_the_configured_purge_lag_target() {
    let provider = fixture();
    let mut writer = provider.connector.connect_unconfigured().await.unwrap();
    let nonce = std::env::var("CULPRIT_SMOKE_OWNER").unwrap();
    assert!(super::replication::valid_owner(&nonce));
    let hostname: String = writer.query_first("/* culprit */ SELECT @@hostname").await.unwrap().unwrap();
    assert_eq!(hostname, format!("culprit-smoke-mysql-{nonce}"));
    let mut reader = provider.connector.connect_unconfigured().await.unwrap();
    let previous: u64 =
        writer.query_first("/* culprit */ SELECT @@GLOBAL.innodb_max_purge_lag").await.unwrap().unwrap();
    let length: u64 = writer
        .query_first(
            "/* culprit */ SELECT COUNT FROM information_schema.INNODB_METRICS WHERE NAME='trx_rseg_history_len'",
        )
        .await
        .unwrap()
        .unwrap();
    let target = length + 32;
    writer.query_drop(format!("/* culprit */ SET GLOBAL innodb_max_purge_lag={target}")).await.unwrap();

    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    };
    let dir = tempfile::tempdir().unwrap();
    let mut outbox = culprit_collector_host::outbox::Outbox::create(
        culprit_collector_host::capture::test_capture_admission(),
        &dir.path().join("outbox"),
        OutboxLimits::default(),
    )
    .unwrap();
    reader.query_drop("/* culprit */ START TRANSACTION WITH CONSISTENT SNAPSHOT").await.unwrap();
    let before = capture::acquire(&mut outbox, fixture(), request.clone(), "purge-history").await;
    for _ in 0..80 {
        writer.query_drop("/* culprit */ UPDATE culprit_smoke.smoke_rows SET value=value+1 WHERE id=1").await.unwrap();
    }
    let after = capture::acquire(&mut outbox, fixture(), request, "purge-history").await;
    reader.query_drop("/* culprit */ ROLLBACK").await.unwrap();
    writer.query_drop(format!("/* culprit */ SET GLOBAL innodb_max_purge_lag={previous}")).await.unwrap();
    reader.disconnect().await.unwrap();
    writer.disconnect().await.unwrap();

    let earlier = before.original_evidence(&outbox).await;
    let latest = after.original_evidence(&outbox).await.with_counter_history(earlier.counter_frame()).unwrap();
    let at = &after.manifest.description.as_ref().unwrap().observation.snapshot().unwrap().observed_until;
    let update = latest.observe(None, &[], at).unwrap();
    let changes: Vec<_> = update
        .revisions
        .iter()
        .filter_map(|revision| match revision.episode.signal.counter_interval()? {
            CounterIncidentInterval::PurgeBacklog(change) => Some(change),
            _ => None,
        })
        .collect();
    let [change] = changes.as_slice() else { panic!("expected one native purge target crossing") };
    assert_eq!(change.after.limit, target.to_string());
    assert!(change.exceeded_limit());
    assert_eq!(change.before.reference.capture, before.manifest.capture);
    assert_eq!(change.after.reference.capture, after.manifest.capture);
}
