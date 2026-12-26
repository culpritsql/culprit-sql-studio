//! What a poll costs while nobody waits for a row, and while hundreds of sessions do.
use super::*;
use std::time::Instant;

const POLLS: usize = 8;

/// Set it to measure with 1,000 waiting as well. That takes a computer which has nothing else to do.
const WITH_A_THOUSAND: &str = "CULPRIT_POLL_COST";

/// A poll names who has the row within its limits. MySQL 8 has so many pairs for 150 waiting that an answer has no room for
/// them, and for 1,000 it has only a part of the sessions in its list of the transactions. The times are printed for
/// whoever measures.
#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture"]
async fn a_poll_names_who_has_the_row_however_many_wait() {
    let fixture = OwnedServer::open();
    let mut control = fixture.control().await;
    let (version, limit): (String, u32) =
        control.query_first("SELECT VERSION(), @@GLOBAL.max_connections").await.unwrap().unwrap();
    control.query_drop("SET GLOBAL max_connections=1200").await.unwrap();
    make_the_table(&mut control).await;
    let mut captures = OwnedCaptures::new().unwrap();
    let thousand = std::env::var_os(WITH_A_THOUSAND).map(|_| 1_000);
    for waiters in [0, 5, 100, 150].into_iter().chain(thousand) {
        let line = Queue::behind_row(&fixture, 1, waiters).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let from = server_time(&mut control).await;
        let (mut took, mut queries) = (Vec::new(), BTreeSet::new());
        for _ in 0..POLLS {
            let began = Instant::now();
            let polled = fixture.capture_request(&mut captures, "poll-cost", poll()).await;
            took.push(began.elapsed().as_millis());
            queries.insert(polled.manifest.source_queries);
            let expected = (waiters > 0).then(|| line.holder.id().to_string()).into_iter().collect();
            assert_eq!(blamed(&incidents(&polled, None).checkpoint), expected, "{version}, {waiters} waiting");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let until = server_time(&mut control).await;
        took.sort_unstable();
        let (middle, longest) = (took[POLLS / 2], took[POLLS - 1]);
        println!("poll-cost {version}|{waiters}|{middle} ms|{longest} ms|{queries:?} queries|{from}|{until}");
        line.end().await;
    }
    control.query_drop("DROP TABLE culprit_queues").await.unwrap();
    control.query_drop(format!("SET GLOBAL max_connections={limit}")).await.unwrap();
    control.disconnect().await.unwrap();
}

async fn server_time(control: &mut Conn) -> String {
    control.query_first("SELECT CAST(NOW(6) AS CHAR)").await.unwrap().unwrap()
}
