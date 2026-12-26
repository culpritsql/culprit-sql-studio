//! The installed host adapter retains the exact counter originals used for an incident.
use super::*;
use culprit_mysql_knowledge::innodb_waits::InnodbWait;
use culprit_mysql_knowledge::operational_history::OperationalChange;
use culprit_mysql_knowledge::own_histories::MysqlChange;
use support::{NativeError, Queryable};

#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture with native member identity"]
async fn two_scheduled_metric_reads_explain_real_innodb_lock_timeouts() {
    let fixture = OwnedServer::open();
    let mut holder = fixture.control().await;
    let mut waiters = Vec::new();
    for _ in 0..NEW_ERRORS {
        waiters.push(fixture.control().await);
    }
    for conn in std::iter::once(&mut holder).chain(&mut waiters) {
        conn.query_drop("USE culprit_smoke").await.unwrap();
    }

    let mut captures = OwnedCaptures::new().unwrap();
    let before = fixture.capture(&mut captures, "lock-timeout").await;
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
    holder.disconnect().await.unwrap();
    for outcome in outcomes {
        assert!(matches!(outcome, Err(NativeError::Server(error)) if error.code == 1205));
    }
    let after = fixture.capture(&mut captures, "lock-timeout").await;
    let earlier = original_evidence(&before);
    let latest = original_evidence(&after).with_counter_history(earlier.counter_frame()).unwrap();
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
    let [interval] = timeouts.as_slice() else { panic!("expected one lock-timeout incident") };
    assert_eq!(interval.increase(), Some(NEW_ERRORS.into()));
    assert_eq!(interval.before.reference.capture, before.manifest.capture);
    assert_eq!(interval.after.reference.capture, after.manifest.capture);
}
