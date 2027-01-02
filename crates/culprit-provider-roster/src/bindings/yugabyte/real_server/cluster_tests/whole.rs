//! Looks at the whole cluster, for tests that need the answer of every node.
use culprit_model::t;
use culprit_yugabyte_knowledge::interactive::YsqlSessions;
use culprit_yugabyte_provider::YugabyteProvider;
use std::time::{Duration, Instant};

/// The server leaves a node out of an answer if it takes longer than `remote_pg_query_execution_rpc_timeout_ms`, and a healthy
/// node on a busy machine can. The read then says that it isn't whole, as it should, so a test looks again. A cluster that is
/// never whole still fails.
const LOOKS: usize = 5;

/// The first look that is whole. Each other one returns what it lacks.
pub(super) async fn whole<T>(what: &str, mut look: impl AsyncFnMut() -> Result<T, String>) -> T {
    for number in 1..=LOOKS {
        let began = Instant::now();
        match look().await {
            Ok(seen) => return seen,
            Err(lacks) => println!("Look {number} at {what} wasn't whole after {:?}: {lacks}", began.elapsed()),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("none of {LOOKS} looks at {what} was whole");
}

/// The sessions of every node that this one sees.
pub(super) async fn sessions(provider: &YugabyteProvider) -> culprit_model::Result<YsqlSessions> {
    let skipped = t!("provider.yugabyte.sessions.node_skipped");
    whole("the sessions", async || match provider.live().await {
        Ok(seen) if seen.notes.iter().any(|note| note.as_str() == skipped) => {
            Err(format!("{skipped} {} sessions", seen.sessions.len()))
        }
        seen => Ok(seen),
    })
    .await
}

/// Looks that only see every node after so many that don't, and how often it had to look.
async fn whole_after(late: usize) -> usize {
    let mut looks = 0;
    whole("a cluster", async || {
        looks += 1;
        if looks > late { Ok(looks) } else { Err("one node".into()) }
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_look_that_lacks_a_node_is_taken_again() {
    for late in 0..LOOKS {
        assert_eq!(whole_after(late).await, late + 1);
    }
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "none of 5 looks at a cluster was whole")]
async fn a_cluster_that_is_never_whole_fails() {
    whole_after(LOOKS).await;
}
