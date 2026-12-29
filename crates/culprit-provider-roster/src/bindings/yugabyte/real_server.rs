//! Tests against a real server. dev/smoke-providers.py starts it: one node for the first two modules, a cluster of three
//! for the last.
mod cluster_tests;
mod database_tests;
mod native_tests;

use crate::yugabyte::YugabyteBinding;
use culprit_pgwire::rows::SimpleQuery;
use culprit_pgwire_host::query_one;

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
