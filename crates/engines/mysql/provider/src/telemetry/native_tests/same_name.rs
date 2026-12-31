//! Databases whose names differ from the chosen one only in case or in an accent.
use super::{
    client_waits::{PATIENT, client, waiting_clients},
    *,
};
use mysql_async::{OptsBuilder, prelude::Queryable};
use std::time::Duration;

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn the_sessions_of_a_database_with_almost_the_same_name_are_not_shown_and_dont_stop_the_poll() {
    const NEVER: Duration = Duration::from_secs(PATIENT as u64);
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let folds: u64 = admin.query_first("SELECT @@lower_case_table_names").await.unwrap().unwrap();
    assert_eq!(folds, 0, "{version}: else the first name is the chosen database");
    let others = ["Culprit_Smoke", "culprit_smóke"];
    for name in others {
        admin.query_drop(format!("CREATE DATABASE IF NOT EXISTS `{name}`")).await.unwrap();
    }
    let opts = OptsBuilder::from_opts(admin.opts().clone());
    let (mut ids, mut clients) = (Vec::new(), Vec::new());
    for name in ["culprit_smoke", others[0], others[1]] {
        let (id, takes) = client(&opts.clone().db_name(Some(name)), "takes_nothing", PATIENT, NEVER).await;
        ids.push(id);
        clients.push(takes);
    }
    // Each has filled the buffer of its connection.
    let wait = format!(
        "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID IN ({}) AND STATE IN ('Sending to client','Writing to net')",
        ids.join(",")
    );
    let mut waiting = 0;
    for _ in 0..100 {
        waiting = admin.query_first::<u64, _>(&wait).await.unwrap().unwrap();
        if waiting == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(waiting, 3, "{version}");

    let (frame, _) = activity(&provider).await;
    let shown = |id: &String| frame.rows.iter().any(|row| row.key.session.id == *id);
    assert_eq!(ids.iter().map(shown).collect::<Vec<_>>(), [true, false, false], "{version}");
    let answer = waiting_clients(&mut admin, &version).await;
    let asked = |id: &String| answer.iter().any(|row| row.get::<u64, _>("id") == id.parse().ok());
    assert_eq!(ids.iter().map(asked).collect::<Vec<_>>(), [true, false, false], "{version}");

    for (id, takes) in ids.iter().zip(clients) {
        admin.query_drop(format!("KILL {id}")).await.unwrap();
        takes.abort();
    }
    for name in others {
        admin.query_drop(format!("DROP DATABASE `{name}`")).await.unwrap();
    }
    admin.disconnect().await.unwrap();
}
