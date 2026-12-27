//! A server can have more sessions than a poll takes. The poll then stops at its limit, but it can still have everybody
//! who waits.

use super::{
    chain::{incident, waits_behind_the_blocker},
    runtime::Runtime,
    support::{Frame, Harness},
};
use crate::capture_fixtures::investigations::investigation_fixture;
use culprit_core::telemetry::*;
use culprit_model::{
    ActivityScopeBasis, NativeActivityIdentity, coverage::StateSourceCoverage, error_detail::CollectionStop,
};
use culprit_protocol::{ActivitySnapshotDescription, DiagnosticLifecycle, activity::CountedSessions};

const ALL_SESSIONS: u32 = 700;
const ROWS_OF_A_POLL: usize = 500;

fn session(id: &str, transaction: Option<&str>) -> TelemetryRecord {
    let mut record = investigation_fixture().baseline_record.record;
    let TelemetryRecord::Activity(row) = &mut record else { panic!("the fixture has a poll") };
    row.key.session = NativeActivityIdentity { id: id.into(), generation: "2020-01-01T08:00:00".into() };
    row.key.request = None;
    row.key.transaction = transaction.map(str::to_owned);
    (row.session_context, row.wait, row.request_counters, row.statement_identity) = (None, None, None, None);
    (row.idle, row.elapsed_ms) = (true, None);
    row.open_transactions = Some(u32::from(transaction.is_some()));
    row.scope = ActivityScopeBasis::SessionDatabase;
    assert!(row.is_valid());
    record
}

/// The first 500 of 700 sessions. Those that aren't in `first` do nothing.
fn first_rows(first: Vec<TelemetryRecord>) -> Vec<TelemetryRecord> {
    let idle = (1_000..).map(|id| session(&id.to_string(), None));
    first.into_iter().chain(idle).take(ROWS_OF_A_POLL).collect()
}

/// What the server counted before the poll took its rows.
fn cut_off(poll: &mut ActivitySnapshotDescription, waiting: u32, idle_in_transaction: u32) {
    let listed = ROWS_OF_A_POLL as u32;
    (poll.native_rows, poll.observations) = (ALL_SESSIONS, listed);
    poll.counted = CountedSessions {
        waiting: Some(waiting),
        running: Some(waiting),
        idle_in_transaction: Some(idle_in_transaction),
        ..CountedSessions::default()
    };
    poll.coverage = StateSourceCoverage::observed(poll.coverage.source.clone(), listed, false);
    poll.coverage.stopped = Some(CollectionStop::RowLimit);
}

/// Session 51 blocks a request. Then it commits, and this is what the next poll makes of the incident.
async fn after_the_blocker_commits(still_waiting: u32) -> DiagnosticEpisode {
    let mut source = investigation_fixture().baseline_source;
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("a poll") };
    cut_off(snapshot, 1, 1);
    let records = first_rows(vec![waits_behind_the_blocker(), session("51", Some("9001"))]);
    let mut runtime = Runtime::from_captured_fixture(Harness::with_activity(Frame { source, records }).await).await;
    let opened = incident(&runtime).await;
    assert_eq!(opened.lifecycle, DiagnosticLifecycle::Active);

    let rows = first_rows(vec![session("51", None)]);
    runtime.next_poll(rows, |poll| cut_off(poll, still_waiting, 0)).await;
    let revisions = runtime.revisions_of_last_poll().await;
    let [after] = revisions.try_into().expect("the poll says something about one incident");
    assert_eq!(after.episode.id, opened.id);
    after.episode
}

#[tokio::test]
async fn an_incident_ends_although_the_poll_stopped_at_its_limit() {
    let ended = after_the_blocker_commits(0).await;
    assert_eq!(ended.lifecycle, DiagnosticLifecycle::Resolved);
    assert!(matches!(ended.recovery, Some(DiagnosticRecoveryProof::CompleteScope { .. })));
}

#[tokio::test]
async fn an_incident_stays_open_as_long_as_the_server_counts_somebody_who_waits_and_is_not_in_the_poll() {
    let open = after_the_blocker_commits(1).await;
    assert_eq!(open.lifecycle, DiagnosticLifecycle::Uncertain);
    assert!(open.recovery.is_none());
}
