//! Reproduce a refused TCP login after the reserved administrator slot is occupied on an owned server.
use super::*;
use mysql_async::{Conn, Opts, prelude::Queryable};

const FIXTURE_MAX_CONNECTIONS: u32 = 10;
const REFUSALS: &str = "SHOW GLOBAL STATUS LIKE 'Connection_errors_max_connections'";

#[tokio::test]
#[ignore = "requires the nonce-owned standalone MySQL or MariaDB fixture"]
async fn operational_interval_explains_a_login_refused_at_the_server_connection_limit() {
    let provider = fixture();
    let mut admin = provider.connector.connect_unconfigured().await.unwrap();
    let nonce = std::env::var("CULPRIT_SMOKE_OWNER").unwrap();
    assert!(super::replication::valid_owner(&nonce));
    let hostname: String = admin.query_first("SELECT /* culprit */ @@hostname").await.unwrap().unwrap();
    assert_eq!(hostname, format!("culprit-smoke-mysql-{nonce}"));

    let directory = tempfile::tempdir().unwrap();
    let mut outbox = culprit_collector_host::outbox::Outbox::create(
        culprit_collector_host::capture::test_capture_admission(),
        &directory.path().join("outbox"),
        OutboxLimits::default(),
    )
    .unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    };
    let before = capture::acquire(&mut outbox, fixture(), request.clone(), "connection-refusals").await;
    let (_, initial): (String, u64) = admin.query_first(REFUSALS).await.unwrap().unwrap();
    let previous_limit: u32 = admin.query_first("SELECT @@GLOBAL.max_connections").await.unwrap().unwrap();
    admin.query_drop(format!("SET GLOBAL max_connections={FIXTURE_MAX_CONNECTIONS}")).await.unwrap();
    let number = provoke_refusal(admin.opts()).await;
    admin.query_drop(format!("SET GLOBAL max_connections={previous_limit}")).await.unwrap();
    assert_eq!(number.unwrap(), Some(1040));
    let (_, final_count): (String, u64) = admin.query_first(REFUSALS).await.unwrap().unwrap();
    assert_eq!(final_count.checked_sub(initial), Some(1));
    let after = capture::acquire(&mut outbox, fixture(), request, "connection-refusals").await;
    let earlier = before.original_evidence(&outbox).await;
    let latest = after.original_evidence(&outbox).await.with_counter_history(earlier.counter_frame()).unwrap();
    let at = &after.manifest.description.as_ref().unwrap().observation.snapshot().unwrap().observed_until;
    let update = latest.observe(None, &[], at).unwrap();
    let interval = update
        .revisions
        .iter()
        .find_map(|revision| match revision.episode.signal.counter_interval()? {
            CounterIncidentInterval::ConnectionRefusals(interval) => Some(interval),
            _ => None,
        })
        .expect("the recorded refusal must produce an incident");
    assert_eq!(interval.increase(), Some(1));
    assert_eq!(interval.before.reference.capture, before.manifest.capture);
    assert_eq!(interval.seconds_since_flush.reference.capture, after.manifest.capture);
    assert_eq!(before.manifest.source_queries, after.manifest.source_queries);
    admin.disconnect().await.unwrap();
}

async fn provoke_refusal(options: &Opts) -> mysql_async::Result<Option<u16>> {
    let mut connections = Vec::new();
    let mut code = None;
    // The original administration connection occupies one slot. The server may reserve one more for an admin.
    for _ in 0..=FIXTURE_MAX_CONNECTIONS {
        match Conn::new(options.clone()).await {
            Ok(connection) => connections.push(connection),
            Err(mysql_async::Error::Server(error)) => {
                code = Some(error.code);
                break;
            }
            Err(error) => return Err(error),
        }
    }
    for connection in connections {
        connection.disconnect().await?;
    }
    Ok(code)
}
