//! The live progress of a running statement, with its plan. If the server shows none, the progress keeps everything else
//! and says why.
use super::*;
use crate::{connect::Scope, read::QueryRead};
use culprit_mysql_knowledge::request_work::MysqlProgress;
use mysql_async::prelude::Queryable;

const READER: &str = "culprit_plan_reader";
/// It runs for at least 8 seconds, but never sleeps for long: MariaDB lets the session write its plan itself, and it does
/// so only between two sleeps.
const LONG_SELECT: &str = "SELECT SLEEP(0.1) FROM smoke_rows a, smoke_rows b, smoke_rows c, smoke_rows d";

/// MariaDB can show the plan of another session's statement as JSON from 10.9 on.
fn shows_plans(version: &str) -> bool {
    !version.contains("MariaDB") || culprit_model::version_at_least(version, [10, 9, 0])
}

/// What the app shows of the session once it runs a statement with these words and the rest is as expected. A statement
/// that has just begun doesn't wait yet and has no plan yet.
async fn seen(
    provider: &crate::MysqlProvider,
    session: u32,
    words: &str,
    expected: impl Fn(&MysqlProgress) -> bool,
) -> MysqlProgress {
    let says = |progress: &MysqlProgress| progress.statement.as_deref().is_some_and(|sql| sql.contains(words));
    seen_at_work(provider, session, |progress| says(progress) && expected(progress)).await
}

async fn seen_at_work(
    provider: &crate::MysqlProvider,
    session: u32,
    expected: impl Fn(&MysqlProgress) -> bool,
) -> MysqlProgress {
    let mut last = None;
    for _ in 0..50 {
        let progress = provider.query_progress(&session.to_string(), true).await.unwrap();
        if progress.running == Some(true) && expected(&progress) {
            return progress;
        }
        last = Some((progress.running, progress.statement, progress.state, progress.note));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("no look saw what was expected, the last one saw {last:?}")
}

async fn end(provider: &crate::MysqlProvider, session: u32) {
    LockScene::connect(provider).await.query_drop(format!("KILL {session}")).await.unwrap();
}

fn names_the_table(progress: &MysqlProgress) -> bool {
    progress.plan.as_ref().is_some_and(|plan| serde_json::to_string(plan).unwrap().contains("smoke_rows"))
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_running_statement_is_shown_with_its_plan() {
    let provider = fixture();
    let mut session = LockScene::connect(&provider).await;
    let version: String = session.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let id = session.id();
    let working = tokio::spawn(async move { session.query_drop(LONG_SELECT).await });
    if shows_plans(&version) {
        let progress = seen(&provider, id, "SLEEP", names_the_table).await;
        assert!(progress.elapsed_ms.is_some(), "{version}");
        // MariaDB counts its operators. MySQL doesn't, and the note says it.
        assert_eq!(progress.note.is_none(), version.contains("MariaDB"), "{version}: {:?}", progress.note);
    } else {
        let why = culprit_model::t!("provider.mysql.progress.no_show_analyze");
        let progress = seen(&provider, id, "SLEEP", |progress| progress.elapsed_ms.is_some()).await;
        assert!(progress.plan.is_none() && progress.note.as_deref() == Some(why.as_str()), "{:?}", progress.note);
    }
    end(&provider, id).await;
    let _ = working.await.unwrap();
}

/// MySQL explains no statement of another session that a client prepared, in any release. Before 9.7, MySQL has no text of
/// it among the statements of a session, and neither has MariaDB.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_running_statement_that_a_client_prepared_is_shown_with_its_plan_or_with_the_reason_why_there_is_none() {
    let provider = fixture();
    let mut session = LockScene::connect(&provider).await;
    let version: String = session.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let id = session.id();
    // The plan of MariaDB has the alias of a table, and only the statement would have its name.
    let sql = format!("{} WHERE smoke_rows.id > ?", LONG_SELECT.replace("smoke_rows a", "smoke_rows"));
    let working = tokio::spawn(async move { session.exec_drop(sql, (0,)).await });
    if version.contains("MariaDB") && shows_plans(&version) {
        seen_at_work(&provider, id, names_the_table).await;
    } else {
        let why = if shows_plans(&version) {
            culprit_model::t!("provider.mysql.progress.no_plan")
        } else {
            culprit_model::t!("provider.mysql.progress.no_show_analyze")
        };
        let progress = seen_at_work(&provider, id, |progress| progress.elapsed_ms.is_some()).await;
        assert!(progress.plan.is_none(), "{version}");
        if is_mysql_since(&version, [9, 7, 0]) {
            assert!(progress.statement.is_some_and(|sql| sql.contains("SLEEP")), "{version}");
        }
        assert!(progress.note.as_deref().is_some_and(|note| note.ends_with(&why)), "{version}: {:?}", progress.note);
    }
    end(&provider, id).await;
    let _ = working.await.unwrap();
}

/// Each line of the setup works as it is, and no server needs the shorter one. A comment for newer releases must stay one on
/// the others, because every session begins with these lines.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn every_server_takes_the_whole_setup_of_a_session_and_writes_its_plans_in_the_old_form() {
    let provider = fixture();
    let mut session = LockScene::connect(&provider).await;
    let version: String = session.query_first("SELECT VERSION()").await.unwrap().unwrap();
    for line in crate::connect::SESSION_SETUP {
        session.query_drop(line.sql).await.unwrap_or_else(|error| panic!("{version}: {}: {error}", line.sql));
    }
    let limits: (u64, u64) = session
        .query_first("SELECT @@SESSION.lock_wait_timeout, @@SESSION.innodb_lock_wait_timeout")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(limits, (2, 2), "{version}");
    let form: Option<(String, String)> =
        session.query_first("SHOW SESSION VARIABLES LIKE 'explain_json_format_version'").await.unwrap();
    let chooses = is_mysql_since(&version, [8, 3, 0]);
    assert_eq!(form.map(|(_, form)| form), chooses.then(|| "1".to_owned()), "{version}");
    let mut reader = ReadSession::new(provider.connector.clone(), CollectionBudget::default(), Scope::Server);
    let rows = reader.read("EXPLAIN FORMAT=JSON SELECT 1", vec![], 1).await.unwrap();
    assert!(rows[0].first_text().unwrap().contains("query_block"), "{version}");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// An application can choose the other optimizer of MySQL 9.7 for its sessions. The server writes its plans only in the new
/// form, whichever one it's asked for.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_statement_of_the_hypergraph_optimizer_is_shown_with_its_plan() {
    let provider = fixture();
    let mut session = LockScene::connect(&provider).await;
    let version: String = session.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let chosen = session.query_drop("SET SESSION optimizer_switch='hypergraph_optimizer=on'").await;
    let has_it = is_mysql_since(&version, [9, 7, 0]);
    assert_eq!(chosen.is_ok(), has_it, "{version}: {chosen:?}");
    if !has_it {
        return;
    }
    let id = session.id();
    let working = tokio::spawn(async move { session.query_drop(LONG_SELECT).await });
    let progress = seen(&provider, id, "SLEEP", names_the_table).await;
    assert!(progress.elapsed_ms.is_some(), "{version}");
    end(&provider, id).await;
    let _ = working.await.unwrap();
}

/// That's the statement that an incident is about.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_statement_that_waits_for_a_row_is_shown_with_its_plan_or_with_the_reason_why_there_is_none() {
    const UPDATE: &str = "UPDATE culprit_plan_rows SET value=2 WHERE id=1";
    let provider = fixture();
    let mut holder = LockScene::connect(&provider).await;
    let version: String = holder.query_first("SELECT VERSION()").await.unwrap().unwrap();
    for sql in [
        "DROP TABLE IF EXISTS culprit_plan_rows",
        "CREATE TABLE culprit_plan_rows(id INT PRIMARY KEY, value INT)",
        "INSERT INTO culprit_plan_rows VALUES (1, 1)",
        "BEGIN",
        "SELECT * FROM culprit_plan_rows WHERE id=1 FOR UPDATE",
    ] {
        holder.query_drop(sql).await.unwrap();
    }
    let mut session = LockScene::connect(&provider).await;
    let id = session.id();
    let waiting = tokio::spawn(async move { session.query_drop(UPDATE).await.unwrap() });
    let mysql = !version.contains("MariaDB");
    let why = if shows_plans(&version) {
        culprit_model::t!("provider.mysql.progress.waits_for_a_lock")
    } else {
        culprit_model::t!("provider.mysql.progress.no_show_analyze")
    };
    let is_told = |progress: &MysqlProgress| match &progress.plan {
        Some(plan) => mysql && serde_json::to_string(plan).unwrap().contains("culprit_plan_rows"),
        None => !mysql && progress.note.as_deref() == Some(why.as_str()),
    };
    let progress = seen(&provider, id, "UPDATE", is_told).await;
    assert!(progress.elapsed_ms.is_some(), "{version}");
    holder.query_drop("ROLLBACK").await.unwrap();
    waiting.await.unwrap();
    holder.query_drop("DROP TABLE culprit_plan_rows").await.unwrap();
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_statement_without_a_plan_keeps_the_rest_of_its_progress() {
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    for sql in ["DROP TABLE IF EXISTS culprit_live_plan", "CREATE TABLE culprit_live_plan(id INT PRIMARY KEY)"] {
        admin.query_drop(sql).await.unwrap();
    }
    let mut holder = LockScene::connect(&provider).await;
    for sql in ["BEGIN", "SELECT * FROM culprit_live_plan"] {
        holder.query_drop(sql).await.unwrap();
    }
    let why = if shows_plans(&version) {
        culprit_model::t!("provider.mysql.progress.no_plan")
    } else {
        culprit_model::t!("provider.mysql.progress.no_show_analyze")
    };
    let mut waiting = Vec::new();
    for (sql, words) in [
        ("ALTER TABLE culprit_live_plan ADD COLUMN value INT", "ALTER TABLE"),
        ("SELECT * FROM culprit_live_plan", "SELECT"),
    ] {
        let mut session = LockScene::connect(&provider).await;
        let id = session.id();
        waiting.push(tokio::spawn(async move { session.query_drop(sql).await.unwrap() }));
        let progress = seen(&provider, id, words, |progress| progress.wait.is_some()).await;
        assert!(progress.plan.is_none() && progress.elapsed_ms.is_some(), "{sql}");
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
async fn mysql_shows_no_plan_of_another_logins_statement_and_the_answer_says_nothing_about_a_password() {
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    if !shows_plans(&version) {
        return;
    }
    for sql in [
        format!("DROP USER IF EXISTS '{READER}'@'%'"),
        format!("CREATE USER '{READER}'@'%' IDENTIFIED BY '{READER}'"),
        format!("GRANT PROCESS ON *.* TO '{READER}'@'%'"),
        format!("GRANT SELECT ON performance_schema.* TO '{READER}'@'%'"),
        format!("GRANT SELECT ON culprit_smoke.* TO '{READER}'@'%'"),
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let spec = ConnectionSpec { user: Some(READER.into()), password: Some(READER.to_owned().into()), ..fixture_spec() };
    let reader = crate::MysqlProvider::new(&spec).unwrap();
    let mut session = LockScene::connect(&provider).await;
    let id = session.id();
    let working = tokio::spawn(async move { session.query_drop(LONG_SELECT).await });
    if version.contains("MariaDB") {
        let progress = seen(&reader, id, "SLEEP", names_the_table).await;
        assert!(progress.note.is_none() && !progress.nodes.is_empty(), "PROCESS is enough: {:?}", progress.note);
    } else {
        let why = culprit_model::t!("provider.mysql.progress.plan_of_another_login");
        let says_why = |progress: &MysqlProgress| progress.note.as_deref().is_some_and(|note| note.ends_with(&why));
        let progress = seen(&reader, id, "SLEEP", says_why).await;
        assert!(progress.plan.is_none() && progress.elapsed_ms.is_some());
    }
    end(&provider, id).await;
    let _ = working.await.unwrap();
    admin.query_drop(format!("DROP USER '{READER}'@'%'")).await.unwrap();
}
