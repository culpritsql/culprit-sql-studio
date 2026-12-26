//! The installed host adapter retains the exact counter originals used for an incident.
use super::*;
use culprit_mysql_knowledge::innodb_waits::InnodbWait;
use culprit_mysql_knowledge::operational_history::OperationalChange;
use culprit_mysql_knowledge::own_histories::MysqlChange;
use support::{Conn, NativeError, Queryable};

/// Twice as many as an incident needs, because MySQL can miss some that end at the same moment. On 8.4 it counted 599 of
/// 600, with 60 at once.
const TIMEOUTS: u32 = 2 * NEW_ERRORS;

/// What the server's own counter says.
async fn count_of(server: &mut Conn) -> u64 {
    let sql = "SELECT COUNT_RESET FROM information_schema.INNODB_METRICS WHERE NAME='lock_timeouts'";
    server.query_first(sql).await.unwrap().unwrap()
}

#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture with native member identity"]
async fn two_scheduled_metric_reads_explain_real_innodb_lock_timeouts() {
    let fixture = OwnedServer::open();
    let mut holder = fixture.control().await;
    let mut waiters = Vec::new();
    for _ in 0..TIMEOUTS {
        waiters.push(fixture.control().await);
    }
    for conn in std::iter::once(&mut holder).chain(&mut waiters) {
        conn.query_drop("USE culprit_smoke").await.unwrap();
    }

    let mut captures = OwnedCaptures::new().unwrap();
    let before = fixture.capture(&mut captures, "lock-timeout").await;
    let at_first = count_of(&mut holder).await;
    holder.query_drop("START TRANSACTION").await.unwrap();
    let locked: Option<u32> = holder.query_first("SELECT id FROM smoke_rows WHERE id=1 FOR UPDATE").await.unwrap();
    assert_eq!(locked, Some(1));
    let mut waiting = tokio::task::JoinSet::new();
    for mut waiter in waiters {
        waiting.spawn(async move {
            waiter.query_drop("SET SESSION innodb_lock_wait_timeout=1").await.unwrap();
            waiter.query_drop("START TRANSACTION").await.unwrap();
            let outcome = waiter.query_drop("SELECT id FROM smoke_rows WHERE id=1 FOR UPDATE").await;
            waiter.query_drop("ROLLBACK").await.unwrap();
            waiter.disconnect().await.unwrap();
            outcome
        });
    }
    let outcomes = waiting.join_all().await;
    holder.query_drop("ROLLBACK").await.unwrap();
    let counted = count_of(&mut holder).await - at_first;
    holder.disconnect().await.unwrap();
    for outcome in outcomes {
        assert!(matches!(outcome, Err(NativeError::Server(error)) if error.code == 1205));
    }
    let after = fixture.capture(&mut captures, "lock-timeout").await;
    let earlier = original_evidence(&before);
    let latest = after_the_read(&earlier, original_evidence(&after));
    let description = after.manifest.description.as_ref().unwrap();
    let update = latest.observe(None, &[], &description.observation.snapshot().unwrap().observed_until).unwrap();
    let timeouts = update
        .revisions
        .iter()
        .filter_map(|revision| match revision.episode.signal.counter_interval()? {
            CounterIncidentInterval::Mysql(MysqlChange::Operational(OperationalChange::Wait(interval)))
                if interval.wait == InnodbWait::LockTimeout =>
            {
                Some(interval)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let [interval] = timeouts.as_slice() else {
        panic!("{} incidents, and the server counted {counted} of {TIMEOUTS} lock timeouts", timeouts.len())
    };
    assert_eq!(interval.increase(), Some(counted));
    assert_eq!(interval.before.reference.capture, before.manifest.capture);
    assert_eq!(interval.after.reference.capture, after.manifest.capture);
}
