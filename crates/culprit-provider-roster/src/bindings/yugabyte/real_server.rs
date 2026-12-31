//! Tests against a real server. dev/smoke-providers.py starts it: one node for `database_tests` and
//! `native_tests`, a cluster of three for the others.
mod cluster_tests;
mod database_tests;
mod native_tests;
mod new_server_tests;

use crate::yugabyte::YugabyteBinding;
use culprit_model::{Capability, ServerInfo, t};
use culprit_pgwire::rows::{SimpleQuery, tagged};
use culprit_pgwire_host::query_one;
use culprit_yugabyte_provider::native_test_support as native;

/// Switches on the views of the whole cluster for this session. Releases before 2026.1 have none, and then it's `false`: a
/// test expects there that each node answers for itself, and that the product says why.
async fn sees_the_cluster(client: &tokio_postgres::Client) -> bool {
    let has_views = native::read_probe(client).await.unwrap().has_global_views;
    if has_views {
        client.batch_execute(&tagged("SET yb_enable_global_views=on")).await.unwrap();
    }
    has_views
}

/// This session as Culprit names it: its node, its process and when it began. A release without a function for the node may
/// show it only in its samples. It takes one a second of the sessions that work then.
async fn own_session(client: &tokio_postgres::Client) -> [String; 3] {
    if native::read_probe(client).await.unwrap().node.is_none() {
        client.simple_query("SELECT pg_sleep(2.2)").await.unwrap();
    }
    let node = native::read_probe(client).await.unwrap().node.expect("the node shows its name");
    let began = native::timestamp("backend_start");
    let sql = format!("SELECT pid::text,{began} AS started FROM pg_stat_activity WHERE pid=pg_backend_pid()");
    let session = query_one(client, &sql).await.unwrap().unwrap();
    [node, session.string("pid"), session.string("started")]
}

/// Only the views of the whole cluster count the use of an index. Where there are none, nobody is told to switch them on.
fn assert_index_usage(server: &ServerInfo, sees_the_cluster: bool) {
    assert_eq!(server.has(Capability::IndexUsage), sees_the_cluster);
    let missing = server.missing.iter().find(|missing| missing.capability == Capability::IndexUsage);
    let fix = missing.map(|missing| missing.fix.as_ref().unwrap().text().to_owned());
    assert_eq!(fix, (!sees_the_cluster).then(|| t!("provider.yugabyte.coverage.no_global_views")));
}

/// Waits until this many sessions of the node are such. A statement that was just sent may not have begun.
async fn until_sessions(observer: &impl SimpleQuery, such: &str, expected: usize) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    let count = format!("/* culprit */ SELECT count(*)::text AS n FROM pg_catalog.pg_stat_activity WHERE {such}");
    loop {
        let seen = query_one(observer, &count).await.unwrap().unwrap().string("n");
        if seen == expected.to_string() {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "{seen} and not {expected} sessions with {such}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Waits until the node runs the `pg_sleep` of this backend.
async fn until_it_sleeps(observer: &impl SimpleQuery, pid: &str) {
    until_sessions(observer, &format!("pid={pid} AND state='active' AND query LIKE '%pg_sleep%'"), 1).await;
}
