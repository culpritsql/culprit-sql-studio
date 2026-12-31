//! Databases whose names differ from the chosen one only in case or in an accent.
use super::{
    client_waits::{PATIENT, client, waiting_clients},
    *,
};
use culprit_model::coverage::sources;
use culprit_mysql_knowledge::metadata_locks::MysqlMetadataLockAvailability;
use culprit_protocol::LocalResourceReadScope;
use mysql_async::{Conn, OptsBuilder, prelude::Queryable};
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
    let shown = ids.iter().map(shown).collect::<Vec<_>>();
    if shown != [true, false, false] {
        panic!("{version} shows {shown:?} of {ids:?}. {}", what_the_lists_have(&mut admin, &provider, &frame).await);
    }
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

/// Two runs on MySQL 8.0 missed the session of the chosen database, and none of 170 tries to repeat that did. So the next
/// one has to say by itself whether the session was gone, whether the server's list lacked it or whether the poll did.
async fn what_the_lists_have(
    admin: &mut Conn,
    provider: &crate::MysqlProvider,
    frame: &ActivityFrame<MysqlActivityPoint>,
) -> String {
    let threads = "SELECT CONCAT_WS('|', NOW(6), t.PROCESSLIST_ID, IFNULL(t.PROCESSLIST_DB,'NULL'),
        IFNULL(t.PROCESSLIST_COMMAND,'NULL'), IFNULL(t.PROCESSLIST_STATE,'NULL'), t.TYPE, t.THREAD_ID,
        IFNULL(e.EVENT_ID,'NULL'), IFNULL(e.END_EVENT_ID,'NULL')) FROM performance_schema.threads t
        LEFT JOIN performance_schema.events_statements_current e ON e.THREAD_ID=t.THREAD_ID WHERE t.PROCESSLIST_ID>0";
    let processes = "SELECT CONCAT_WS('|', NOW(6), ID, IFNULL(DB,'NULL'), COMMAND, IFNULL(STATE,'NULL'), TIME)
        FROM information_schema.PROCESSLIST";
    let threads: Vec<String> = admin.query(threads).await.unwrap();
    let processes: Vec<String> = admin.query(processes).await.unwrap();
    let polled = |frame: &ActivityFrame<MysqlActivityPoint>| {
        let rows = frame.rows.iter().map(|row| format!("{} {:?} {}", row.key.session.id, row.database, row.state));
        format!("{:#?} with {:?}", rows.collect::<Vec<_>>(), frame.snapshot)
    };
    let (again, _) = activity(provider).await;
    format!(
        "The poll had {}. After it, performance_schema.threads has {threads:#?}, information_schema.PROCESSLIST has \
         {processes:#?}, and another poll has {}",
        polled(frame),
        polled(&again)
    )
}

/// Each of these tables has its own session that lets nobody write. Whoever wants to write waits for only one of them.
const STOCKS: [&str; 3] = ["culprit_smoke.culprit_stock", "culprit_smoke.Culprit_Stock", "Culprit_Smoke.culprit_stock"];

/// The holders of the three tables, and the one that has the wanted table.
async fn holders(provider: &crate::MysqlProvider, wanted: &str) -> (Vec<Conn>, String) {
    let (mut holders, mut owner) = (Vec::new(), None);
    for table in STOCKS {
        let mut holder = LockScene::connect(provider).await;
        holder.query_drop(format!("LOCK TABLES {table} READ")).await.unwrap();
        if table == wanted {
            owner = Some(holder.id().to_string());
        }
        holders.push(holder);
    }
    (holders, owner.unwrap())
}

/// The sessions whose locks on its table the request is shown with.
async fn tickets(provider: &crate::MysqlProvider, id: &str) -> Vec<String> {
    let (frame, _) = activity(provider).await;
    let request = frame.rows.iter().find(|row| row.key.session.id == id).expect("whoever waits");
    let scope = LocalResourceReadScope::from_context(&frame.context).unwrap();
    let source = culprit_mysql_knowledge::activity::SOURCE;
    let asked = BlockingRequest::from_origin(source, question(&frame, request).origin(), Some(scope)).unwrap();
    let budget = asked.bounded_budget(&CollectionBudget::default());
    let mut reader = frozen_reader(provider, CaptureSelection::Blocking(Box::new(asked)), &budget);
    let FrozenCapture::Blocking(answer) = read_frozen(&mut reader).await else { panic!("native blocking capture") };
    let row = answer.frame.rows.iter().find(|row| row.key.session.id == id).expect("whoever waits");
    let resources = row.wait.iter().flat_map(|wait| wait.resources.iter().flatten());
    let point = resources.filter_map(|resource| resource.native.as_ref()).next_back().expect("the locks on the table");
    assert_eq!(point.availability, MysqlMetadataLockAvailability::Observed);
    point.tickets.iter().map(|ticket| ticket.owner_process_id.clone().unwrap()).collect()
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn only_whoever_has_this_very_table_is_named_and_not_who_has_one_with_almost_the_same_name() {
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let listed = LockScene::list_locks(&mut admin, true).await;
    admin.query_drop("CREATE DATABASE IF NOT EXISTS Culprit_Smoke").await.unwrap();
    for table in STOCKS {
        admin.query_drop(format!("CREATE TABLE IF NOT EXISTS {table}(id INT PRIMARY KEY)")).await.unwrap();
        admin.query_drop(format!("REPLACE INTO {table} VALUES (1)")).await.unwrap();
    }
    for wanted in STOCKS {
        let mut scenes = vec![vec![format!("DELETE FROM {wanted} WHERE id=2")]];
        // MariaDB lets both go on.
        if !version.contains("MariaDB") {
            scenes.push(vec![format!("FLUSH TABLES {wanted}"), format!("SELECT COUNT(*) FROM {wanted}")]);
        }
        for requests in scenes {
            let (holders, owner) = holders(&provider, wanted).await;
            let mut running = Vec::new();
            for sql in requests {
                let scene = format!("{version}: {sql}");
                let mut session = LockScene::connect(&provider).await;
                let id = session.id().to_string();
                let request = sql.clone();
                running.push(tokio::spawn(async move {
                    session.query_drop(request).await.unwrap();
                    session.disconnect().await.unwrap();
                }));
                let answer = LockScene::asked(&provider, &id).await.unwrap();
                let status = (answer.closure.status, answer.missing.as_slice());
                let row = answer.frame.rows.iter().find(|row| row.key.session.id == id).expect("whoever waits");
                let named = row.wait.iter().flat_map(|wait| &wait.owners).map(|owner| match owner {
                    ActivityWaitOwner::Session { id, .. } => id.as_str(),
                    other => panic!("{scene}: {other:?}"),
                });
                let named = named.collect::<Vec<_>>();
                if sql.starts_with("FLUSH") {
                    // The server doesn't say for which of the three open tables it waits, so any name could be wrong.
                    let unclear = [MissingPart { part: AnswerPart::Locks, reason: MissingReason::UnclearLock }];
                    let expected = (BlockingClosureStatus::LockEvidenceLimit, unclear.as_slice());
                    assert_eq!((status, named.len()), (expected, 0), "{scene}: {named:?}");
                    continue;
                }
                assert_eq!(status, (BlockingClosureStatus::Observed, [].as_slice()), "{scene}");
                assert_eq!(named, [owner.as_str()], "{scene}: exactly one has the table");
                assert_eq!(answer.frame.rows.len(), 2, "{scene}: nobody else is in the way");
                let live = provider.live().await.unwrap();
                let row = live.sessions.iter().find(|row| row.id == id).expect("whoever waits");
                assert_eq!(row.blocked_by.as_ref(), Some(&owner), "{scene}: live");
                // This list is only of the chosen database.
                if sql.starts_with("DELETE FROM culprit_smoke.") {
                    let mut sessions = tickets(&provider, &id).await;
                    sessions.sort();
                    sessions.dedup();
                    let mut expected = [owner.clone(), id];
                    expected.sort();
                    assert_eq!(sessions, expected, "{scene}: the locks on this table");
                }
            }
            for holder in holders {
                holder.disconnect().await.unwrap();
            }
            for waiting in running {
                waiting.await.unwrap();
            }
        }
    }
    for table in STOCKS {
        admin.query_drop(format!("DROP TABLE {table}")).await.unwrap();
    }
    admin.query_drop("DROP DATABASE Culprit_Smoke").await.unwrap();
    LockScene::list_locks(&mut admin, listed).await;
    admin.disconnect().await.unwrap();
}

/// The server counts a statement once for each database, and gives it the same digest in all of them. Its list keeps the
/// counts of a database that is gone.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_scan_has_the_statements_and_errors_of_its_own_database_and_of_no_other() {
    // The other database runs it first, so a lookup that compares names like words finds that row.
    const RUNS: [(&str, u32, u32); 3] = [("Culprit_Smoke", 5, 3), ("culprit_smoke", 4, 1), ("culprit_smóke", 6, 2)];
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let table = format!("culprit_same_{}", std::process::id());
    let sql = format!("SELECT COUNT(*) FROM {table}");
    for (database, runs, failed) in RUNS {
        admin.query_drop(format!("CREATE DATABASE IF NOT EXISTS `{database}`")).await.unwrap();
        admin.query_drop(format!("USE `{database}`")).await.unwrap();
        for _ in 0..failed {
            admin.query_drop(&sql).await.expect_err("the table isn't there yet");
        }
        admin.query_drop(format!("CREATE TABLE {table}(id INT PRIMARY KEY)")).await.unwrap();
        for _ in failed..runs {
            admin.query_drop(&sql).await.unwrap();
        }
    }
    let options = SnapshotOptions { plans: 0, top_queries: 10_000, ..Default::default() };
    let scan = provider.acquire("same-name", &options, |_, _| unreachable!("it selects no native failures")).await;
    let scan = scan.unwrap();
    let snapshot = scan.base().fields();
    let said = scan.base().source_outcome(sources::WORKLOAD);
    let workload = snapshot.workload.as_ref().unwrap_or_else(|| panic!("{version}: no statements: {said:?}"));
    let counts =
        workload.queries.iter().filter(|query| query.text.contains(&table) && query.text.starts_with("SELECT"));
    let counts = counts.map(|query| (query.executions, query.costs.as_ref().and_then(|costs| costs.failed)));
    let (_, runs, failed) = RUNS[1];
    assert_eq!(counts.collect::<Vec<_>>(), [(f64::from(runs), Some(f64::from(failed)))], "{version}");
    for (database, ..) in RUNS {
        admin.query_drop(format!("DROP TABLE `{database}`.{table}")).await.unwrap();
    }
    for (database, ..) in [RUNS[0], RUNS[2]] {
        admin.query_drop(format!("DROP DATABASE `{database}`")).await.unwrap();
    }
    admin.disconnect().await.unwrap();
}
