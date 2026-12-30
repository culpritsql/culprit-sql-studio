//! A pinned read view holds committed undo history on the nonce-owned test server.
use super::*;
use culprit_mysql_knowledge::operational_history::OperationalChange;
use culprit_mysql_knowledge::own_histories::MysqlChange;
use support::{Conn, Queryable};

const MOST_CHANGES: usize = 10_000;

async fn history_length(session: &mut Conn) -> u64 {
    let length = "/* culprit */ SELECT COUNT FROM information_schema.INNODB_METRICS WHERE NAME='trx_rseg_history_len'";
    session.query_first(length).await.unwrap().unwrap()
}

#[tokio::test]
#[ignore = "requires the nonce-owned standalone MySQL or MariaDB fixture"]
async fn a_pinned_read_view_grows_undo_history_past_the_configured_purge_lag_target() {
    let fixture = OwnedServer::open();
    let mut writer = fixture.control().await;
    let hostname: String = writer.query_first("/* culprit */ SELECT @@hostname").await.unwrap().unwrap();
    assert_eq!(hostname, format!("culprit-smoke-mysql-{}", fixture.owner));
    let mut reader = fixture.control().await;
    let previous: u64 =
        writer.query_first("/* culprit */ SELECT @@GLOBAL.innodb_max_purge_lag").await.unwrap().unwrap();
    let length = history_length(&mut writer).await;
    let target = length + 32;
    writer.query_drop(format!("/* culprit */ SET GLOBAL innodb_max_purge_lag={target}")).await.unwrap();

    reader.query_drop("/* culprit */ START TRANSACTION WITH CONSISTENT SNAPSHOT").await.unwrap();
    let mut captures = OwnedCaptures::new().unwrap();
    let before = fixture.capture(&mut captures, "purge-history").await;
    // The server may still remove what the tests before this one left, so the new changes alone have to exceed the target.
    let mut changes = 0;
    while history_length(&mut writer).await <= length + target {
        writer.query_drop("/* culprit */ UPDATE culprit_smoke.smoke_rows SET value=value+1 WHERE id=1").await.unwrap();
        changes += 1;
        assert!(changes < MOST_CHANGES, "the history doesn't grow past {target}");
    }
    let after = fixture.capture(&mut captures, "purge-history").await;
    reader.query_drop("/* culprit */ ROLLBACK").await.unwrap();
    writer.query_drop(format!("/* culprit */ SET GLOBAL innodb_max_purge_lag={previous}")).await.unwrap();
    reader.disconnect().await.unwrap();
    writer.disconnect().await.unwrap();

    let earlier = original_evidence(&before);
    let latest = after_the_read(&earlier, original_evidence(&after));
    let at = &after.manifest.description.as_ref().unwrap().observation.snapshot().unwrap().observed_until;
    let update = latest.observe(None, &[], at).unwrap();
    let changes: Vec<_> = update
        .revisions
        .iter()
        .filter_map(|revision| match revision.episode.signal.counter_interval()? {
            CounterIncidentInterval::Mysql(MysqlChange::Operational(OperationalChange::PurgeBacklog(change))) => {
                Some(change)
            }
            _ => None,
        })
        .collect();
    let [change] = changes.as_slice() else { panic!("expected one native purge target crossing") };
    assert_eq!(change.after.limit.get(), target);
    assert!(change.exceeded_limit());
    assert_eq!(change.before.reference.capture, before.manifest.capture);
    assert_eq!(change.after.reference.capture, after.manifest.capture);
}
