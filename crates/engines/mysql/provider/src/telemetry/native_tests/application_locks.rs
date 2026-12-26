//! An update waits for a row of a session that waits in `GET_LOCK()` itself. Only whoever has that lock lets both go on.
use super::*;
use mysql_async::prelude::Queryable;
use std::time::Duration;

const UPDATE: &str = "UPDATE culprit_named_locks SET value=value+1 WHERE id=1";
const PLAIN: &str = "SELECT GET_LOCK('culprit order 4711', 60)";
const INSIDE: &str = "UPDATE culprit_named_locks SET value=value+1 WHERE id=2 AND GET_LOCK('culprit order 4711', 60)=1";
const BY_VARIABLE: &str = "SELECT GET_LOCK(@name, 60)";

/// Whether the server lists the lock of the session at the head.
#[derive(Clone, Copy, Debug, PartialEq)]
enum List {
    /// The Performance Schema is off, as on a new MariaDB.
    Impossible,
    Off,
    /// Somebody turned it on after the lock was taken.
    TooLate,
    On,
}

/// Who waits for whom from the update on, with "?" if that's only likely.
fn chain<'a>(from: &'a str, roles: &[(String, &'a str)], front: impl Fn(&str) -> Option<(String, bool)>) -> String {
    let role = |id: &str| roles.iter().find(|(known, _)| known == id).map_or("somebody else", |(_, role)| *role);
    let (mut said, mut id) = (role(from).to_owned(), from.to_owned());
    while let Some((owner, is_likely)) = front(&id) {
        said += if is_likely { " <? " } else { " < " };
        said += role(&owner);
        id = owner;
    }
    said
}

fn owner_in(answer: &BlockingCapture, id: &str) -> Option<(String, bool)> {
    let row = answer.frame.rows.iter().find(|row| row.key.session.id == id)?;
    let [ActivityWaitOwner::Session { id, .. }] = row.wait.as_ref()?.owners.as_slice() else { return None };
    Some((id.clone(), row.blocking_status == ActivityBlockingStatus::OnlyCandidate))
}

/// What the live view and the question of an incident say about one queue.
async fn said(
    provider: &crate::MysqlProvider,
    admin: &mut mysql_async::Conn,
    list: List,
    wait: &'static str,
) -> [String; 2] {
    if list != List::Impossible {
        LockScene::list_locks(admin, list == List::On).await;
    }
    let mut holder = LockScene::connect(provider).await;
    let mut queued = LockScene::connect(provider).await;
    let mut update = LockScene::connect(provider).await;
    // Since MySQL 5.7 a session can have several of these locks. The one that it wants is another one.
    for (session, numbers) in [(&mut holder, [4710, 4711]), (&mut queued, [4712, 4713])] {
        for number in numbers {
            let got: Option<u8> =
                session.exec_first("SELECT GET_LOCK(?, 0)", (format!("culprit order {number}"),)).await.unwrap();
            assert_eq!(got, Some(1));
        }
    }
    queued.query_drop("SET @name='culprit order 4711'").await.unwrap();
    for sql in ["BEGIN", UPDATE] {
        queued.query_drop(sql).await.unwrap();
    }
    if list == List::TooLate {
        LockScene::list_locks(admin, true).await;
    }
    let roles = [(holder.id(), "holder"), (queued.id(), "queued"), (update.id(), "update")]
        .map(|(id, role)| (id.to_string(), role));
    let id = update.id().to_string();
    let waiting = tokio::spawn(async move {
        queued.query_drop(wait).await.unwrap();
        queued.query_drop("ROLLBACK").await.unwrap();
        queued.disconnect().await.unwrap();
    });
    let updating = tokio::spawn(async move {
        update.query_drop(UPDATE).await.unwrap();
        update.disconnect().await.unwrap();
    });
    let live = loop {
        let live = provider.live().await.unwrap();
        let waits = |role: &str| {
            let (id, _) = roles.iter().find(|(_, known)| *known == role).unwrap();
            live.sessions.iter().find(|row| row.id == *id).and_then(|row| row.wait.clone())
        };
        let is_blocked = live.sessions.iter().any(|row| row.id == id && row.blocked_by.is_some());
        if is_blocked && waits("queued").as_deref() == Some("User lock") {
            break live;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let asked = if list == List::Impossible { None } else { Some(LockScene::asked(provider, &id).await.unwrap()) };
    holder.disconnect().await.unwrap();
    waiting.await.unwrap();
    updating.await.unwrap();

    let in_live = chain(&id, &roles, |id| {
        let row = live.sessions.iter().find(|row| row.id == id)?;
        Some((row.blocked_by.clone()?, row.blocking_status == Some(ActivityBlockingStatus::OnlyCandidate)))
    });
    let is_told = live.notes.iter().any(|note| note.as_str().contains("GET_LOCK()"));
    assert!(!format!("{:?}", live.lock_waits).contains("culprit order"), "an application makes the name up");
    let asked = asked.map(|answer| {
        assert!(!format!("{:?}", answer.frame.rows).contains("culprit order"), "an application makes the name up");
        format!("{:?}: {}", answer.closure.status, chain(&id, &roles, |id| owner_in(&answer, id)))
    });
    [in_live + if is_told { ", and a note" } else { "" }, asked.unwrap_or_else(|| "can't be asked".into())]
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_session_that_waits_in_get_lock_is_the_head_of_a_chain_for_nobody() {
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    for sql in [
        "DROP TABLE IF EXISTS culprit_named_locks",
        "CREATE TABLE culprit_named_locks(id INT PRIMARY KEY, value INT)",
        "INSERT INTO culprit_named_locks VALUES (1, 1), (2, 2)",
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let records: Option<bool> = admin.query_first("SELECT @@GLOBAL.performance_schema").await.unwrap();
    let named = "update < queued < holder";
    let likely = "update < queued <? holder";
    let doubt = "update < queued";
    let noted = "update < queued, and a note";
    const NO: &str = "can't be asked";
    let scenes = if records == Some(true) {
        vec![
            (List::On, PLAIN, named, format!("Observed: {named}")),
            (List::On, BY_VARIABLE, named, format!("Observed: {named}")),
            (List::TooLate, PLAIN, named, format!("Observed: {named}")),
            (List::TooLate, INSIDE, likely, format!("Observed: {likely}")),
            (List::TooLate, BY_VARIABLE, noted, format!("DepthLimit: {doubt}")),
            (List::Off, PLAIN, named, format!("Observed: {named}")),
            (List::Off, INSIDE, likely, format!("Observed: {likely}")),
            (List::Off, BY_VARIABLE, noted, format!("DepthLimit: {doubt}")),
        ]
    } else {
        vec![
            (List::Impossible, PLAIN, named, NO.into()),
            (List::Impossible, INSIDE, likely, NO.into()),
            (List::Impossible, BY_VARIABLE, noted, NO.into()),
        ]
    };
    let listed = if records == Some(true) { LockScene::list_locks(&mut admin, true).await } else { false };
    let (mut expected, mut seen) = (Vec::new(), Vec::new());
    for (list, wait, live, answer) in scenes {
        expected.push((list, wait, [live.to_owned(), answer]));
        seen.push((list, wait, said(&provider, &mut admin, list, wait).await));
    }
    if records == Some(true) {
        LockScene::list_locks(&mut admin, listed).await;
    }
    admin.query_drop("DROP TABLE culprit_named_locks").await.unwrap();
    admin.disconnect().await.unwrap();
    assert_eq!(seen, expected, "seen, and what it has to be");
}
