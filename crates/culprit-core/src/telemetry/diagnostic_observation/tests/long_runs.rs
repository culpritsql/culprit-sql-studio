//! A run is compared with earlier ones, and all runs of the same work that take too long are one incident.
use super::{
    ActivityObservation, DiagnosticActivityRow, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticLifecycle,
    DiagnosticObservationUpdate, DiagnosticSignal, actor, frame_at, waits::behind,
};
use crate::telemetry::{SessionNativeContext, activity::tests::native_session_context};
use culprit_checks::blocking::{EarlierRuns, RunLimits};
use culprit_model::{Counter, workload::family::WorkExtent};
use culprit_mssql::{activity::session_context::MssqlRequestExecution, request_work::mssql_request_statement_identity};
use culprit_portable_roster::engine_ids::MSSQL;
use culprit_protocol::{
    ActivityBlockingStatus, DiagnosticAnalysisStatus, SourcePartition,
    blocking::{UsualRun, UsualRunOf},
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
use std::collections::BTreeMap;

const MINUTE_MS: u64 = 60_000;
/// Objects 293 and 294 of database 5.
const LOAD: &str = "0300050025010000839C2A0000000000";
const CLEAN: &str = "0300050026010000839C2A0000000000";

/// A call of this procedure that began `ran` minutes ago.
fn calls(session: &str, procedure: &str, ran: u64) -> ActivityObservation {
    let mut row = actor();
    native_session_context(&mut row, "running", "2020-01-01T07:00:00.1533333");
    row.key.session.id = session.into();
    row.statement_identity = mssql_request_statement_identity(procedure, 0, 80, 5);
    row.query_hash = Some("A1B2".into());
    (row.wait, row.elapsed_ms) = (None, Some(Counter::new(ran * MINUTE_MS)));
    let native = row.session_context.as_mut().and_then(|session| session.native.as_deref_mut());
    let Some(SessionNativeContext::Mssql(native)) = native else { panic!("a session of SQL Server") };
    native.request = Some(MssqlRequestExecution {
        transaction_id: None,
        nest_level: Some("1".into()),
        statement_handle: None,
        statement_context: None,
        plan_hash: None,
        plan_handle: None,
        query_memory: None,
    });
    row
}

/// Polls of one server. A restarted collector knows only what the checkpoint says.
#[derive(Default)]
struct Polls {
    before: Option<DiagnosticCheckpoint>,
    /// So many minutes the longest earlier run took.
    usual: Option<u64>,
}

impl Polls {
    fn take(&mut self, minute: u64, rows: Vec<ActivityObservation>) -> DiagnosticObservationUpdate {
        // The clock of the frames has one hour.
        let known: BTreeMap<_, _> = rows
            .iter()
            .flat_map(|row| row.run_keys())
            .zip(std::iter::repeat(self.usual))
            .filter_map(|(key, usual)| Some((key, usual?)))
            .flat_map(|(key, usual)| {
                let longest_ms = Counter::new(usual * MINUTE_MS);
                let limit_ms = u32::try_from(longest_ms.get() * 2).unwrap();
                let run = UsualRun { longest_ms, extent: WorkExtent::AtLeast, of: UsualRunOf::Work, limit_ms };
                began().map(move |began| (EarlierRuns { key: key.clone(), began }, run.clone()))
            })
            .collect();
        let frame = frame_at(minute, minute + 1, rows, true, MSSQL, 1433);
        let rows: Vec<_> =
            frame.2.iter().map(|(reference, observation)| DiagnosticActivityRow { reference, observation }).collect();
        let policy = ActivityPolicy::default();
        let limits = RunLimits::with_earlier_runs(&policy, &known);
        let update = super::super::observe_diagnostic_activity(
            &frame.0,
            &frame.1,
            &rows,
            self.before.as_ref(),
            limits,
            "2020-01-01T01:00:00Z",
        );
        let update = update.unwrap();
        assert!(update.checkpoint.episodes.iter().all(DiagnosticEpisode::is_valid));
        self.before = Some(serde_json::from_slice(&serde_json::to_vec(&update.checkpoint).unwrap()).unwrap());
        update
    }

    /// Two polls, because one can't tell whether a request pauses.
    fn see(&mut self, minute: u64, row: impl Fn(u64) -> ActivityObservation) -> DiagnosticObservationUpdate {
        self.take(minute, vec![row(0)]);
        self.take(minute + 1, vec![row(1)])
    }
}

/// Every hour in which a request of these tests can have begun.
fn began() -> impl Iterator<Item = culprit_model::ledger::UtcHour> {
    let midnight = culprit_model::UtcInstant::parse("2020-01-01T00:00:00Z").unwrap();
    let midnight = culprit_model::ledger::UtcHour::containing(&midnight).0;
    (midnight - 4..=midnight).map(culprit_model::ledger::UtcHour)
}

fn slow(update: &DiagnosticObservationUpdate) -> Vec<(String, DiagnosticLifecycle)> {
    let episodes = update.checkpoint.episodes.iter().filter(|episode| episode.signal.is_only_slow());
    episodes.map(|episode| (episode.id.clone(), episode.lifecycle)).collect()
}

fn runs(update: &DiagnosticObservationUpdate) -> Vec<(String, u64)> {
    let [episode] = &update.checkpoint.episodes[..] else { panic!("one incident") };
    let runs = &episode.long_runs().unwrap().runs;
    runs.iter().map(|run| (run.request.session.id.clone(), run.longest_ms.get() / MINUTE_MS)).collect()
}

#[test]
fn a_procedure_is_too_long_from_twice_its_longest_earlier_run() {
    let mut polls = Polls { usual: Some(40), ..Polls::default() };
    assert_eq!(slow(&polls.see(1, |minute| calls("60", LOAD, 78 + minute))), []);
    let opened = polls.take(3, vec![calls("60", LOAD, 80)]);
    assert_eq!(slow(&opened).len(), 1);
    let case = opened.checkpoint.episodes[0].long_runs().unwrap();
    assert_eq!(case.usual.as_ref().map(|usual| usual.longest_ms.get()), Some(40 * MINUTE_MS));
    // Without an earlier run, five minutes are too long.
    let unknown = Polls::default().see(1, |minute| calls("60", LOAD, 4 + minute));
    assert_eq!(slow(&unknown).len(), 1);
    assert_eq!(unknown.checkpoint.episodes[0].long_runs().unwrap().usual, None);
}

#[test]
fn every_run_of_a_procedure_that_takes_too_long_belongs_to_one_incident() {
    let mut polls = Polls::default();
    let first = polls.see(1, |minute| calls("60", LOAD, 6 + minute));
    let [(id, DiagnosticLifecycle::Active)] = &slow(&first)[..] else { panic!("one incident") };
    let between = polls.take(3, vec![]);
    assert_eq!(slow(&between), slow(&first), "another run can come within the hour");
    polls.take(12, vec![calls("61", LOAD, 6), calls("62", CLEAN, 6)]);
    let second = polls.take(13, vec![calls("61", LOAD, 7), calls("62", CLEAN, 7)]);
    let mut found = slow(&second);
    found.retain(|(other, _)| other == id);
    assert_eq!((found.len(), slow(&second).len()), (1, 2), "the other procedure has its own incident");
}

#[test]
fn an_incident_lists_each_run_with_its_longest_time_and_shows_the_newest() {
    let mut polls = Polls::default();
    polls.see(1, |minute| calls("60", LOAD, 6 + minute));
    let update = polls.see(5, |minute| calls("61", LOAD, 8 + minute));
    assert_eq!(runs(&update), [("60".to_string(), 7), ("61".into(), 9)]);
    let [episode] = &update.checkpoint.episodes[..] else { panic!("one incident") };
    let DiagnosticSignal::Activity { key, .. } = &episode.signal else { panic!("a long run") };
    assert_eq!(key.session.id, "60", "the run that opened it");
    assert_ne!(episode.first, episode.latest);
}

#[test]
fn an_incident_ends_after_an_hour_without_a_run_that_takes_too_long() {
    let after = |quiet_minutes: u64, last: Vec<ActivityObservation>| {
        let mut polls = Polls::default();
        polls.see(1, |minute| calls("60", LOAD, 6 + minute));
        let watch =
            polls.before.as_mut().and_then(|checkpoint| checkpoint.watches.of_mut(&SourcePartition::Target)).unwrap();
        // The last poll adds one minute.
        watch.reached.covered_ms = Counter::new(watch.reached.covered_ms.get() + (quiet_minutes - 1) * MINUTE_MS);
        let update = polls.take(3, last);
        let changed: Vec<_> = update.revisions.iter().map(|revision| revision.episode.lifecycle).collect();
        changed
    };
    assert_eq!(after(59, vec![]), []);
    assert_eq!(after(60, vec![]), [DiagnosticLifecycle::Resolved]);
    assert_eq!(after(60, vec![calls("61", LOAD, 1)]), [DiagnosticLifecycle::Resolved], "this one is quick so far");
    assert_eq!(after(60, vec![calls("60", LOAD, 8)]), [DiagnosticLifecycle::Active], "it still runs");
}

/// Of a call that hangs, twice its usual time can be hours. A lock that it waits for doesn't hide behind that.
#[test]
fn a_lock_wait_opens_its_incident_at_once_also_in_a_call_that_usually_takes_long() {
    let mut row = calls("60", LOAD, 3);
    let waits = behind("60", "51");
    (row.wait, row.waiting_on_lock, row.blocking_status) =
        (waits.wait, waits.waiting_on_lock, ActivityBlockingStatus::Known);
    let update = Polls { usual: Some(40), ..Polls::default() }.take(1, vec![row, calls("51", CLEAN, 1)]);
    let [episode] = &update.checkpoint.episodes[..] else { panic!("one incident") };
    assert!(matches!(episode.signal, DiagnosticSignal::LockWait { .. }));
}

#[test]
fn a_question_that_came_too_late_for_the_first_run_is_asked_about_the_second() {
    let mut polls = Polls::default();
    polls.see(1, |minute| calls("60", LOAD, 6 + minute));
    let checkpoint = polls.before.as_mut().unwrap();
    let episode = &mut checkpoint.episodes[0];
    episode.analysis = DiagnosticAnalysisStatus::Unresolved;
    episode.issue = Some(DiagnosticAnalysisIssue::NativeContextGone);
    assert!(episode.may_ask_again(), "the queue has to let the second one in");
    let update = polls.see(5, |minute| calls("61", LOAD, 8 + minute));
    let [episode] = &update.checkpoint.episodes[..] else { panic!("one incident") };
    assert_eq!((episode.analysis, &episode.issue), (DiagnosticAnalysisStatus::Pending, &None));
}
