//! What a poll costs while nobody waits, and while hundreds of sessions wait for a row or behind a change of a table.
use super::{
    table_queues::{self, list_table_locks, poll_while_all_wait},
    *,
};

const POLLS: usize = 8;

/// Set it to measure with 1,000 waiting as well. That takes a computer which has nothing else to do.
const WITH_A_THOUSAND: &str = "CULPRIT_POLL_COST";

/// A poll names who has the row within its limits. MySQL 8 has so many pairs for 150 waiting that an answer has no room for
/// them, and for 1,000 it has only a part of the sessions in its list of the transactions.
#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture"]
async fn a_poll_names_who_has_the_row_however_many_wait() {
    names_the_holder_however_many_wait("row").await;
}

/// Everybody waits for the `ALTER TABLE`, and the poll still finds the forgotten transaction behind it.
#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture"]
async fn a_poll_names_who_forgot_a_transaction_however_many_wait_for_the_table() {
    names_the_holder_however_many_wait("table").await;
}

/// The times are printed for whoever measures.
async fn names_the_holder_however_many_wait(lock: &str) {
    let fixture = OwnedServer::open();
    let mut control = fixture.control().await;
    let version: String = control.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let limit = let_connect(&mut control, 1_200).await;
    let list = list_table_locks(&mut control, "YES").await;
    let mut captures = OwnedCaptures::new().unwrap();
    let thousand = std::env::var_os(WITH_A_THOUSAND).map(|_| 1_000);
    for waiters in [0, 5, 100, 150].into_iter().chain(thousand) {
        make_the_table(&mut control).await;
        let line = match (lock, waiters) {
            ("table", 1..) => Queue::behind_a_change(&fixture, WorksIn::TheSame, waiters - 1).await,
            _ => Queue::behind_row(&fixture, WorksIn::TheSame, 1, waiters).await,
        };
        // Nobody has to wait for a server on which nobody waits.
        if waiters > 0 {
            let (waits, worth_an_incident) = match lock {
                "table" => (table_queues::WAITS, table_queues::WORTH_AN_INCIDENT),
                _ => (WORKS, WORTH_AN_INCIDENT),
            };
            line.until_everybody(waits, &fixture).await;
            tokio::time::sleep(worth_an_incident).await;
        }
        // Whoever comes later waits for the change, and only that one waits for the holder.
        let change = if lock == "table" { line.waiters.get(..1).unwrap_or_default() } else { &[] };
        let from = server_time(&mut control).await;
        let (mut took, mut queries) = (Vec::new(), BTreeSet::new());
        for _ in 0..POLLS {
            let (polled, time) = poll_while_all_wait(&fixture, &mut captures, "poll-cost", change).await;
            took.push(time.as_millis());
            queries.insert(polled.manifest.source_queries);
            let expected = (waiters > 0).then(|| line.holder.id().to_string()).into_iter().collect();
            let blamed = blamed(&incidents(&polled, None).checkpoint);
            assert_eq!(blamed, expected, "{version}, {waiters} waiting for the {lock}");
            tokio::time::sleep(NEXT_POLL).await;
        }
        let until = server_time(&mut control).await;
        took.sort_unstable();
        let (middle, longest) = (took[POLLS / 2], took[POLLS - 1]);
        println!("poll-cost {version}|{waiters}|{middle} ms|{longest} ms|{queries:?} queries|{from}|{until}|{lock}");
        line.end().await;
    }
    control.query_drop("DROP TABLE culprit_queues").await.unwrap();
    list_table_locks(&mut control, &list).await;
    put_the_limit_back(&mut control, limit).await;
    control.disconnect().await.unwrap();
}

async fn server_time(control: &mut Conn) -> String {
    control.query_first("SELECT CAST(NOW(6) AS CHAR)").await.unwrap().unwrap()
}
