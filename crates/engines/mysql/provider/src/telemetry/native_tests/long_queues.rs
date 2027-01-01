//! Many sessions wait for the same row, and the question is about one of them.
use super::*;
use mysql_async::prelude::Queryable;

/// With more than 180, MariaDB may leave its list of the waits out, and only says how many there are. With fewer than 201 it
/// has the list all the same.
const WAITING: usize = 190;
const UPDATE: &str = "UPDATE culprit_long_queue SET value=value+1 WHERE id=1";

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn somebody_in_a_queue_of_190_learns_who_has_the_row_and_who_is_in_front() {
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let room: u64 = admin.query_first("SELECT @@GLOBAL.max_connections").await.unwrap().unwrap();
    for sql in [
        "DROP TABLE IF EXISTS culprit_long_queue",
        "CREATE TABLE culprit_long_queue(id INT PRIMARY KEY, value INT) ENGINE=InnoDB",
        "INSERT INTO culprit_long_queue VALUES (1, 0)",
        "SET GLOBAL max_connections=400",
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let mut holder = LockScene::connect(&provider).await;
    for sql in ["BEGIN", UPDATE] {
        holder.query_drop(sql).await.unwrap();
    }
    let holder_id = holder.id().to_string();
    let (mut ids, mut running) = (Vec::new(), Vec::new());
    for place in 0..WAITING {
        let mut session = LockScene::connect(&provider).await;
        let id = session.id().to_string();
        running.push(tokio::spawn(async move {
            session.query_drop(UPDATE).await.unwrap();
            session.disconnect().await.unwrap();
        }));
        // Only the order of the first ones matters.
        if place < 3 {
            until_innodb_lists(&mut admin, &format!("trx_state='LOCK WAIT' AND trx_mysql_thread_id={id}")).await;
        }
        ids.push(id);
    }
    let everybody_waits = format!(
        "trx_mysql_thread_id={holder_id} AND {WAITING}=(
            SELECT COUNT(*) FROM information_schema.INNODB_TRX WHERE trx_state='LOCK WAIT')"
    );
    until_innodb_lists(&mut admin, &everybody_waits).await;
    let answer = LockScene::asked(&provider, &ids[2]).await;
    holder.query_drop("ROLLBACK").await.unwrap();
    holder.disconnect().await.unwrap();
    for waiting in running {
        waiting.await.unwrap();
    }
    for sql in [format!("SET GLOBAL max_connections={room}"), "DROP TABLE culprit_long_queue".into()] {
        admin.query_drop(sql).await.unwrap();
    }
    admin.disconnect().await.unwrap();

    let answer = answer.unwrap();
    // InnoDB names everybody in front at once, so nobody asks what those two wait for.
    assert_eq!((answer.closure.status, answer.missing.as_slice()), (BlockingClosureStatus::DepthLimit, [].as_slice()));
    let seen: std::collections::BTreeSet<_> = answer.frame.rows.iter().map(|row| &row.key.session.id).collect();
    assert_eq!(seen, [&holder_id, &ids[0], &ids[1], &ids[2]].into(), "nobody behind it is in the way");
}
