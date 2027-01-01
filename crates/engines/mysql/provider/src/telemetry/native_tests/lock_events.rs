//! Whether MySQL says which statement of a transaction took the lock on a row. It says it almost, so whoever is named by
//! this alone can only be a possible one.
//!
//! `data_locks.EVENT_ID` is how far the session had counted its events when InnoDB wrote the lock down, so the last
//! statement that began before it wrote it. But InnoDB writes one record for all rows of a page that a transaction locks in
//! the same way, and none for a row that the transaction itself has added, until somebody else waits for it.
use super::*;
use mysql_async::prelude::Queryable;
use std::time::Duration;

const TAKES: &str = "UPDATE culprit_lock_events SET n=n+1 WHERE id=5";
const ANOTHER_ROW: &str = "UPDATE culprit_lock_events SET n=n+1 WHERE id=7";
const NEW_ROW: &str = "INSERT INTO culprit_lock_events VALUES (500,0)";
const CHANGES_THE_NEW_ROW: &str = "UPDATE culprit_lock_events SET n=n+1 WHERE id=500";
const WANTS_THE_ROW: &str = "SELECT n FROM culprit_lock_events WHERE id=5 FOR UPDATE";
const WANTS_THE_NEW_ROW: &str = "SELECT n FROM culprit_lock_events WHERE id=500 FOR UPDATE";
const OF_THE_TRIGGER: &str = "UPDATE culprit_lock_events_log SET n=n+1 WHERE id=1";

/// What the last statement was that the session in front began before InnoDB wrote down the lock. No row, if nobody waits yet.
const NAMED: &str = "SELECT (SELECT s.SQL_TEXT FROM (SELECT THREAD_ID,EVENT_ID,SQL_TEXT FROM performance_schema.events_statements_history
   UNION ALL SELECT THREAD_ID,EVENT_ID,SQL_TEXT FROM performance_schema.events_statements_current) s
  WHERE s.THREAD_ID=g.THREAD_ID AND g.THREAD_ID<>me.THREAD_ID AND s.EVENT_ID<g.EVENT_ID ORDER BY s.EVENT_ID DESC LIMIT 1)
 FROM performance_schema.threads me
 JOIN performance_schema.data_lock_waits w ON w.REQUESTING_THREAD_ID=me.THREAD_ID
 JOIN performance_schema.data_locks g ON g.ENGINE_LOCK_ID=w.BLOCKING_ENGINE_LOCK_ID
 WHERE me.PROCESSLIST_ID=? LIMIT 1";

struct Scene {
    title: &'static str,
    /// What the transaction runs after its `BEGIN`.
    steps: Vec<&'static str>,
    wants: &'static str,
    names: Option<&'static str>,
}

impl Scene {
    fn new(title: &'static str, steps: &[&'static str], names: Option<&'static str>) -> Self {
        Self { title, steps: steps.to_vec(), wants: WANTS_THE_ROW, names }
    }

    async fn check(&self, provider: &crate::MysqlProvider, admin: &mut mysql_async::Conn) {
        let mut holder = LockScene::connect(provider).await;
        holder.query_drop("BEGIN").await.unwrap();
        for sql in &self.steps {
            holder.query_drop(*sql).await.unwrap();
        }
        let mut waiter = LockScene::connect(provider).await;
        let (id, wants) = (waiter.id(), self.wants);
        let waiting = tokio::spawn(async move {
            waiter.query_drop(wants).await.unwrap();
            waiter.disconnect().await.unwrap();
        });
        let mut named: Option<Option<String>> = None;
        for _ in 0..200 {
            named = admin.exec_first(NAMED, (id,)).await.unwrap();
            if named.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        holder.query_drop("ROLLBACK").await.unwrap();
        holder.disconnect().await.unwrap();
        waiting.await.unwrap();
        let named = named.unwrap_or_else(|| panic!("nobody waited: {}", self.title));
        assert_eq!(named.as_deref(), self.names, "{}", self.title);
    }
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn the_event_of_a_lock_leads_to_its_statement_only_if_nothing_else_locked_the_same_page() {
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    // MariaDB and MySQL 5.7 have no list of locks with an event, so nothing there leads to a statement.
    let events = "SELECT COUNT(*) FROM information_schema.COLUMNS
        WHERE TABLE_NAME IN ('data_locks','INNODB_LOCKS') AND COLUMN_NAME='EVENT_ID'";
    let has_events = admin.query_first::<u64, _>(events).await.unwrap() == Some(1);
    assert_eq!(has_events, is_mysql_since(&version, [8, 0, 0]), "{version}");
    if !has_events {
        return;
    }
    for sql in [
        "DROP TABLE IF EXISTS culprit_lock_events, culprit_lock_events_log, culprit_lock_events_other",
        "DROP PROCEDURE IF EXISTS culprit_lock_events_change",
        "CREATE TABLE culprit_lock_events(id INT PRIMARY KEY, n INT NOT NULL)",
        "CREATE TABLE culprit_lock_events_log(id INT PRIMARY KEY, n INT NOT NULL)",
        "CREATE TABLE culprit_lock_events_other(id INT PRIMARY KEY, n INT NOT NULL)",
        "INSERT INTO culprit_lock_events VALUES (5,0),(7,0)",
        "INSERT INTO culprit_lock_events_log VALUES (1,0)",
        "INSERT INTO culprit_lock_events_other VALUES (1,0)",
        "CREATE PROCEDURE culprit_lock_events_change() UPDATE culprit_lock_events SET n=n+1 WHERE id=5",
        "CREATE TRIGGER culprit_lock_events_written AFTER UPDATE ON culprit_lock_events_other FOR EACH ROW \
         UPDATE culprit_lock_events_log SET n=n+1 WHERE id=1",
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let writes_another_table = "INSERT INTO culprit_lock_events_other VALUES (2,0)";
    let fires_the_trigger = "UPDATE culprit_lock_events_other SET n=n+1 WHERE id=1";
    let mut long_ago = vec![TAKES];
    long_ago.resize(12, "SELECT 1");
    let scenes = [
        Scene::new("the only change", &[TAKES], Some(TAKES)),
        Scene::new("more work since", &[TAKES, ANOTHER_ROW, "SELECT 1"], Some(TAKES)),
        Scene::new("another table before", &[writes_another_table, TAKES], Some(TAKES)),
        Scene::new(
            "another row of the page in the transaction before",
            &[ANOTHER_ROW, "COMMIT", "BEGIN", TAKES],
            Some(TAKES),
        ),
        Scene::new("in a procedure", &["CALL culprit_lock_events_change()", "SELECT 1"], Some(TAKES)),
        Scene {
            wants: "SELECT n FROM culprit_lock_events_log WHERE id=1 FOR UPDATE",
            ..Scene::new("by a trigger", &[fires_the_trigger, "SELECT 1"], Some(OF_THE_TRIGGER))
        },
        Scene::new("more statements since than the server keeps", &long_ago, None),
        Scene { wants: WANTS_THE_NEW_ROW, ..Scene::new("a new row", &[NEW_ROW, "SELECT 1"], None) },
        // These two are why nobody is certain. Each time another statement of the transaction took the lock.
        Scene::new("another row of the same page before", &[ANOTHER_ROW, TAKES], Some(ANOTHER_ROW)),
        Scene {
            wants: WANTS_THE_NEW_ROW,
            ..Scene::new("a new row that is changed later", &[NEW_ROW, CHANGES_THE_NEW_ROW], Some(CHANGES_THE_NEW_ROW))
        },
    ];
    for scene in &scenes {
        scene.check(&provider, &mut admin).await;
    }
    for sql in [
        "DROP PROCEDURE culprit_lock_events_change",
        "DROP TABLE culprit_lock_events, culprit_lock_events_log, culprit_lock_events_other",
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    admin.disconnect().await.unwrap();
}
