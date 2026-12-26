//! The live progress of a statement that the server shows no plan of. It keeps everything else and says why.
use super::*;
use culprit_mysql_knowledge::request_work::MysqlProgress;
use mysql_async::prelude::Queryable;

const READER: &str = "culprit_plan_reader";

/// What the app shows of the session, once it runs a statement with these words.
async fn seen(provider: &crate::MysqlProvider, session: u32, words: &str) -> MysqlProgress {
    for _ in 0..100 {
        let progress = provider.query_progress(&session.to_string(), true).await.unwrap();
        if progress.running == Some(true) && progress.statement.as_deref().is_some_and(|sql| sql.contains(words)) {
            return progress;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("no look saw the statement running")
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_statement_without_a_plan_keeps_the_rest_of_its_progress() {
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    for sql in ["DROP TABLE IF EXISTS culprit_live_plan", "CREATE TABLE culprit_live_plan(id INT PRIMARY KEY)"] {
        admin.query_drop(sql).await.unwrap();
    }
    let mut holder = LockScene::connect(&provider).await;
    for sql in ["BEGIN", "SELECT * FROM culprit_live_plan"] {
        holder.query_drop(sql).await.unwrap();
    }
    let mut waiting = Vec::new();
    for (sql, words) in [
        ("ALTER TABLE culprit_live_plan ADD COLUMN value INT", "ALTER TABLE"),
        ("SELECT * FROM culprit_live_plan", "SELECT"),
    ] {
        let mut session = LockScene::connect(&provider).await;
        let id = session.id();
        waiting.push(tokio::spawn(async move { session.query_drop(sql).await.unwrap() }));
        let progress = seen(&provider, id, words).await;
        assert!(progress.plan.is_none() && progress.elapsed_ms.is_some() && progress.wait.is_some(), "{sql}");
        let why = culprit_model::t!("provider.mysql.progress.no_plan");
        assert!(progress.note.as_deref().unwrap().ends_with(&why), "{sql}: {:?}", progress.note);
    }
    holder.query_drop("ROLLBACK").await.unwrap();
    for session in waiting {
        session.await.unwrap();
    }
    admin.query_drop("DROP TABLE culprit_live_plan").await.unwrap();
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn the_statement_of_another_login_is_shown_without_its_plan_and_without_a_word_about_the_password() {
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    for sql in [
        format!("DROP USER IF EXISTS '{READER}'@'%'"),
        format!("CREATE USER '{READER}'@'%' IDENTIFIED BY '{READER}'"),
        format!("GRANT PROCESS ON *.* TO '{READER}'@'%'"),
        format!("GRANT SELECT ON performance_schema.* TO '{READER}'@'%'"),
        format!("GRANT SELECT ON culprit_smoke.* TO '{READER}'@'%'"),
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let spec = ConnectionSpec { user: Some(READER.into()), password: Some(READER.to_owned().into()), ..fixture_spec() };
    let reader = crate::MysqlProvider::new(&spec).unwrap();
    let mut session = LockScene::connect(&provider).await;
    let id = session.id();
    let working = tokio::spawn(async move { session.query_drop("SELECT SLEEP(3) FROM smoke_rows").await.unwrap() });
    let progress = seen(&reader, id, "SLEEP").await;
    if version.contains("MariaDB") {
        assert!(progress.note.is_none(), "PROCESS is enough there: {:?}", progress.note);
        assert!(!progress.nodes.is_empty());
    } else {
        let why = culprit_model::t!("provider.mysql.progress.plan_of_another_login");
        assert!(progress.plan.is_none() && progress.elapsed_ms.is_some());
        assert!(progress.note.as_deref().unwrap().ends_with(&why), "{:?}", progress.note);
        assert!(seen(&provider, id, "SLEEP").await.plan.is_some(), "its own login has it");
    }
    working.await.unwrap();
    admin.query_drop(format!("DROP USER '{READER}'@'%'")).await.unwrap();
}
