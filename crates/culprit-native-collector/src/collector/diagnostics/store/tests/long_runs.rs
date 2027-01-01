//! How long a procedure takes is only known from the polls that saw it run, also after the collector was restarted.
use super::*;
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, analyze_pending},
    outbox::Outbox,
};
use culprit_core::telemetry::{ActivitySessionContext, SessionNativeContext};
use culprit_model::{Counter, identity::SessionLifecycle, workload::family::WorkExtent};
use culprit_mssql::{
    activity::session_context::{MssqlRequestExecution, MssqlSessionContext, MssqlSessionTimeTokens},
    request_work::mssql_request_statement_identity,
};
use std::path::Path;
use tokio_util::sync::CancellationToken;

const MINUTE_MS: u64 = 60_000;
const PROCEDURE: &str = "0300050025010000839C2A0000000000";

/// A call of one procedure that has run for so many minutes.
fn call(session: &str, ran: u64) -> ActivityObservation {
    let mut row = activity(session);
    row.elapsed_ms = Some(Counter::new(ran * MINUTE_MS));
    row.statement_identity = mssql_request_statement_identity(PROCEDURE, 0, 80, 5);
    let login = row.key.session.generation.clone();
    let native = MssqlSessionContext {
        native_state: "running".into(),
        login_established: true,
        tds_protocol_version: None,
        elapsed_ms: None,
        session_database_id: None,
        session_database_name: None,
        request_database_id: None,
        times: MssqlSessionTimeTokens {
            login_without_offset: login,
            last_request_start_without_offset: None,
            last_request_end_without_offset: None,
        },
        has_current_request: true,
        request_connection_id: None,
        idle_connection: None,
        request: Some(MssqlRequestExecution {
            transaction_id: None,
            nest_level: Some("1".into()),
            statement_handle: None,
            statement_context: None,
            plan_hash: None,
            plan_handle: None,
            query_memory: None,
        }),
        transaction: None,
    };
    row.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: Some(Counter::new(0)),
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(SessionNativeContext::Mssql(native))),
    }));
    row
}

/// A collector that starts, analyzes these polls and stops. They are one second apart.
async fn after(path: &Path, polls: Vec<(u32, Vec<ActivityObservation>)>) -> DiagnosticCheckpoint {
    let mut files = match path.exists() {
        true => Files::open(test_capture_admission(), path).unwrap(),
        false => Files::create(test_capture_admission(), path, OutboxLimits::default()).unwrap(),
    };
    files.recover().unwrap();
    let count = u32::try_from(polls.len()).unwrap();
    for (second, rows) in polls {
        baseline(&mut files, rows, true, second);
    }
    drop(files);
    let mut outbox = Outbox::open(test_capture_admission(), path).unwrap();
    outbox.recover().await.unwrap();
    let policies = DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default());
    let done = analyze_pending(&mut outbox, &policies.unwrap(), &CancellationToken::new(), count, None).await;
    assert_eq!(done.unwrap(), count);
    let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap();
    page.checkpoints.into_iter().next().unwrap()
}

#[tokio::test]
async fn a_run_that_ended_is_what_the_next_one_is_compared_with_after_a_restart() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let first = after(&path, vec![(0, vec![call("42", 20)]), (1, vec![call("42", 20)]), (2, vec![])]).await;
    let [incident] = &first.episodes[..] else { panic!("nothing was known, and it ran for more than five minutes") };
    assert_eq!(incident.long_runs().unwrap().usual, None);

    let second = after(&path, vec![(3, vec![call("43", 25)]), (4, vec![call("43", 39)])]).await;
    let [seen] = &second.watches.of(&culprit_protocol::SourcePartition::Target).unwrap().long[..] else {
        panic!("one request runs for long")
    };
    let usual = seen.usual.as_ref().unwrap();
    assert_eq!((usual.longest_ms.get(), usual.extent), (20 * MINUTE_MS, WorkExtent::AtLeast));
    let runs = |checkpoint: &DiagnosticCheckpoint| {
        checkpoint.episodes.iter().map(|episode| episode.long_runs().unwrap().runs.len()).collect::<Vec<_>>()
    };
    assert_eq!(runs(&second), [1], "39 minutes are less than twice as long");

    let third = after(&path, vec![(5, vec![call("43", 40)])]).await;
    assert_eq!(runs(&third), [2], "the same incident");
}
