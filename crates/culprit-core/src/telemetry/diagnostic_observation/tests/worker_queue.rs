//! A connection that waits for a worker has no request yet, so no poll sees it. The recorded read of the queue opens its
//! incident, by the limits of every other wait.
use super::{
    ActivityPolicy, CaptureIdentity, CaptureRevision, CollectionDescription, DatabaseIdentity, DiagnosticCheckpoint,
    DiagnosticEvidenceRef, DiagnosticObservationUpdate, DiagnosticOriginalRow, DiagnosticRecoveryProof, ExportedRecord,
    NativeIdentity, SnapshotDataset, SourceContinuity, SourceObservation, SourcePartition, StateSnapshotDescription,
    StateSourceCoverage, TelemetryRecord, digest, observe_diagnostic_activity,
};
use crate::telemetry::{DiagnosticEpisode, DiagnosticOriginalEvidence, DiagnosticReport};
use culprit_checks::{
    blocking::{OnThisServer, OtherTarget, watched},
    views::incident_history::{ReportedEpisode, shortened_list},
};
use culprit_model::{Counter, MeasurementScope, SharedResourceIdentity, SharedResourceKind, UtcInstant};
use culprit_mssql::{
    operations::queues::{QueueKind, QueueSample},
    resources::pool,
};
use culprit_portable_roster::engine_ids::MSSQL;
use culprit_protocol::{CollectionTarget, DiagnosticLifecycle};

/// How many wait, and how many milliseconds the longest wait has lasted.
type Waiting = (u64, Option<u64>);
const NOBODY: Waiting = (0, None);

fn queue(of_database: Waiting, without_session: Waiting) -> QueueSample {
    QueueSample {
        kind: QueueKind::WorkerTasks,
        count: Counter::new(of_database.0),
        scope: MeasurementScope::Database,
        unattributed_count: Counter::new(without_session.0),
        unattributed_longest_wait_ms: without_session.1.map(Counter::new),
        longest_wait_ms: of_database.1.map(Counter::new),
        minimum_wait_ms: 100,
    }
}

fn read(minute: u32, queue: QueueSample, before: Option<&DiagnosticCheckpoint>) -> DiagnosticObservationUpdate {
    read_beside(minute, queue, before, None)
}

/// The same for a collector that also watches the server of the database.
fn read_beside(
    minute: u32,
    queue: QueueSample,
    before: Option<&DiagnosticCheckpoint>,
    others: Option<&OnThisServer<DiagnosticEpisode>>,
) -> DiagnosticObservationUpdate {
    let database = DatabaseIdentity::server(MSSQL, "db", "fixture.invalid", 1433, None);
    let row = crate::Observation::engine_sample(
        queue.kind.source_id(),
        queue.kind.observation_key(),
        crate::facts::MssqlFact::Queue(queue).into(),
    );
    observe_beside(minute, Place::served(database.into(), "operational-state"), vec![row], true, (before, others))
}

/// The schedulers of an instance that several databases share. At each one so many tasks wait. Nobody polls it.
fn schedulers(minute: u32, waiting: &[u64], before: Option<&DiagnosticCheckpoint>) -> DiagnosticObservationUpdate {
    of_schedulers(minute, waiting, true, before)
}

/// `is_all` is false if the read stopped before it had every scheduler.
fn of_schedulers(
    minute: u32,
    waiting: &[u64],
    is_all: bool,
    before: Option<&DiagnosticCheckpoint>,
) -> DiagnosticObservationUpdate {
    let place = Place::served(CollectionTarget::Shared(instance()), "shared-operational-state");
    observe(minute, place, rows_of(waiting), is_all, before)
}

/// The schedulers of the process that serves an elastic pool.
fn of_a_pool(
    minute: u32,
    waiting: &[u64],
    start: &str,
    before: Option<&DiagnosticCheckpoint>,
) -> DiagnosticObservationUpdate {
    of_a_pool_since(minute, waiting, (start, None), before)
}

/// The start has a name. The read can also say in which minute it was.
fn of_a_pool_since(
    minute: u32,
    waiting: &[u64],
    (start, started): (&str, Option<u32>),
    before: Option<&DiagnosticCheckpoint>,
) -> DiagnosticObservationUpdate {
    let at = at(minute);
    let read = pool::fixture::of_process(&at, &at, Some(start));
    let place = Place {
        target: CollectionTarget::Shared(read.before.pool.clone()),
        partition: read.partition(),
        source: pool::MSSQL_POOL_OPERATIONAL_SOURCE,
        pool: Some(read),
        started,
    };
    observe(minute, place, rows_of(waiting), true, before)
}

fn rows_of(waiting: &[u64]) -> Vec<crate::Observation> {
    let rows = (0..).zip(waiting).map(|(id, tasks)| {
        let sample = culprit_mssql::resources::schedulers::fixture::with_waiting(id, *tasks);
        crate::Observation::from_counters(culprit_mssql::read_sources::resources::SCHEDULERS.id, sample).unwrap()
    });
    rows.collect()
}

/// Whose read it is, and in which process.
struct Place {
    target: CollectionTarget,
    partition: SourcePartition,
    source: &'static str,
    pool: Option<pool::MssqlPoolCurrentAuthority>,
    started: Option<u32>,
}

impl Place {
    fn served(target: CollectionTarget, source: &'static str) -> Self {
        let partition = SourcePartition::InstanceLocal { member: Some(instance()), epoch: Some("startup".into()) };
        Self { target, partition, source, pool: None, started: None }
    }
}

fn at(minute: u32) -> String {
    format!("2020-01-01T12:{minute:02}:00Z")
}

fn instance() -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("deployment"),
        native: NativeIdentity::new("member"),
    }
}

fn observe(
    minute: u32,
    place: Place,
    rows: Vec<crate::Observation>,
    is_all: bool,
    before: Option<&DiagnosticCheckpoint>,
) -> DiagnosticObservationUpdate {
    observe_beside(minute, place, rows, is_all, (before, None))
}

fn observe_beside(
    minute: u32,
    place: Place,
    rows: Vec<crate::Observation>,
    is_all: bool,
    (before, others): (Option<&DiagnosticCheckpoint>, Option<&OnThisServer<DiagnosticEpisode>>),
) -> DiagnosticObservationUpdate {
    let read_at = at(minute);
    let count = u32::try_from(rows.len()).unwrap();
    let observation = match place.pool {
        Some(authority) => {
            let mut snapshot = pool::fixture::poll_of(&authority, &rows[0].source, count, is_all);
            let started = place.started.map(|minute| UtcInstant::parse(&at(minute)).unwrap());
            snapshot.sources[0] = snapshot.sources[0].clone().with_server_start(started);
            let scope = crate::facts::MssqlFact::MssqlPoolCurrentScope { authority: Box::new(authority) };
            SourceObservation::engine_snapshot(snapshot, scope)
        }
        None => SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: read_at.clone(),
            observed_until: read_at.clone(),
            records: count,
            sources: vec![StateSourceCoverage::observed(rows[0].source.to_string(), count, is_all)],
        }),
    };
    let source = CollectionDescription {
        target: place.target,
        partition: place.partition,
        source: place.source.into(),
        continuity: SourceContinuity::Unverified,
        observation,
    };
    let roster = culprit_portable_roster::builtin_roster();
    // The collector numbers every capture that it keeps.
    let revision =
        CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: (minute + 1).to_string() };
    let capture = CaptureIdentity { observation_id: format!("queue-{minute}"), revision: Some(revision) };
    let engine = crate::test_support::engine(&roster, &MSSQL);
    let rows: Vec<_> = (0..)
        .zip(rows)
        .map(|(ordinal, row)| {
            let row = ExportedRecord::new_in(&source, &capture, TelemetryRecord::Operational(row), engine).unwrap();
            let read = digest(read_at.as_bytes());
            (DiagnosticEvidenceRef::from_export(&source, &read, &row, ordinal).unwrap(), row.record)
        })
        .collect();
    // The collector hands over every row of the read, also one that says that nobody waits.
    let handed: Vec<_> = rows.iter().map(|(reference, record)| DiagnosticOriginalRow { reference, record }).collect();
    let original = DiagnosticOriginalEvidence::new(&source, &rows[0].0.capture_ref(), &handed).unwrap();
    original.with_history(before, &[]).unwrap().beside(others).observe(before, &[], &read_at).unwrap()
}

/// The open incidents after each read, every five minutes. A restarted collector knows only what the checkpoint says.
pub(super) fn open_after<Read>(
    reads: &[Read],
    observe: impl Fn(u32, &Read, Option<&DiagnosticCheckpoint>) -> DiagnosticObservationUpdate,
) -> Vec<usize> {
    let mut before = None;
    let mut open = Vec::new();
    for (number, read) in (1..).zip(reads) {
        let mut checkpoint = observe(5 * number, read, before.as_ref()).checkpoint;
        open.push(checkpoint.episodes.iter().filter(|incident| !incident.lifecycle.has_ended()).count());
        checkpoint.episodes.retain(DiagnosticEpisode::retained_in_checkpoint);
        before = Some(serde_json::from_slice(&serde_json::to_vec(&checkpoint).unwrap()).unwrap());
    }
    open
}

fn incidents(reads: &[QueueSample]) -> Vec<usize> {
    open_after(reads, |minute, queue, before| read(minute, queue.clone(), before))
}

fn incidents_of_the_instance(reads: &[&[u64]]) -> Vec<usize> {
    open_after(reads, |minute, waiting, before| schedulers(minute, waiting, before))
}

#[test]
fn one_new_connection_that_waits_a_second_for_a_worker_opens_an_incident() {
    assert_eq!(incidents(&[queue(NOBODY, (1, Some(1_000)))]), [1]);
    assert_eq!(incidents(&[queue(NOBODY, (1, Some(999)))]), [0]);
    assert_eq!(incidents(&[queue((1, Some(1_000)), NOBODY)]), [1], "a task of this database counts as before");
    assert_eq!(incidents(&[queue(NOBODY, NOBODY), queue(NOBODY, NOBODY)]), [0, 0], "an empty queue is normal");
}

/// The database and its server count the same queue, each in a read of its own, and nothing says which of them comes first.
#[test]
fn a_shortage_that_a_database_counted_first_goes_on_in_the_incident_of_its_server() {
    let waits = || queue(NOBODY, (1, Some(1_000)));
    let own = read(0, waits(), None).checkpoint;
    let first = schedulers(0, &[5, 0], None).checkpoint;
    let of_the_server = schedulers(5, &[5, 0], Some(&first)).checkpoint.episodes;
    let [server] = &of_the_server[..] else { panic!("the server has it too") };
    let watched =
        |open: &[DiagnosticEpisode]| OnThisServer::Itself(Some(OtherTarget { answers: true, open: open.to_vec() }));

    let still = read_beside(10, waits(), Some(&own), Some(&watched(&[])));
    let [revision] = &still.revisions[..] else { panic!("{:?}", still.revisions) };
    assert_eq!((revision.episode.lifecycle, &revision.episode.goes_on_in), (DiagnosticLifecycle::Active, &None));

    let there = watched(&of_the_server);
    let ended = read_beside(10, waits(), Some(&own), Some(&there));
    let [revision] = &ended.revisions[..] else { panic!("{:?}", ended.revisions) };
    assert_eq!(
        (&revision.episode.id, revision.episode.lifecycle),
        (&own.episodes[0].id, DiagnosticLifecycle::Resolved)
    );
    assert_eq!(revision.episode.goes_on_in.as_ref().map(|other| &other.id), Some(&server.id));

    let opened = read_beside(10, waits(), None, Some(&there));
    assert!(opened.revisions.is_empty(), "the server has it already");
    let opened = read_beside(10, waits(), None, Some(&watched(&[])));
    assert_eq!(opened.revisions.len(), 1, "the server is watched and has no incident");
}

#[test]
fn five_short_waits_open_an_incident_only_in_the_second_read_in_a_row() {
    let five = || queue(NOBODY, (5, Some(400)));
    let four = || queue(NOBODY, (4, Some(400)));
    assert_eq!(incidents(&[five(), five()]), [0, 1]);
    assert_eq!(incidents(&[four(), four(), four()]), [0, 0, 0]);
    assert_eq!(incidents(&[five(), four(), five()]), [0, 0, 0]);
    assert_eq!(incidents(&[five(), queue(NOBODY, NOBODY), five(), five()]), [0, 0, 0, 1], "nobody waited in between");
    let of_both = || queue((2, Some(300)), (3, Some(400)));
    assert_eq!(incidents(&[of_both(), of_both()]), [0, 1], "they wait for the same workers");
}

#[test]
fn waits_whose_time_nobody_measured_count_only_by_their_number() {
    assert_eq!(incidents(&[queue(NOBODY, (4, None)), queue(NOBODY, (4, None))]), [0, 0]);
    assert_eq!(incidents(&[queue(NOBODY, (5, None)), queue(NOBODY, (5, None))]), [0, 1]);
}

#[test]
fn a_poll_between_two_reads_forgets_nothing() {
    let mut before = read(0, queue(NOBODY, (5, Some(400))), None).checkpoint;
    let polled = UtcInstant::parse("2020-01-01T12:01:00Z").unwrap();
    before.watches = watched(None, (&SourcePartition::Target, &"a".repeat(64)), &polled, true).into();
    assert_eq!(read(5, queue(NOBODY, (5, Some(400))), Some(&before)).checkpoint.episodes.len(), 1);
}

#[test]
fn all_schedulers_together_are_one_queue_and_nobody_measured_its_time() {
    assert_eq!(incidents_of_the_instance(&[&[2, 0, 3], &[2, 0, 3]]), [0, 1]);
    assert_eq!(incidents_of_the_instance(&[&[2, 0, 2], &[2, 0, 2], &[2, 0, 2]]), [0, 0, 0]);
    assert_eq!(incidents_of_the_instance(&[&[5, 0, 0], &[0, 0, 0], &[5, 0, 0]]), [0, 0, 0], "nobody waited in between");
    assert_eq!(incidents_of_the_instance(&[&[900, 900]]), [0], "one read can't show that it goes on");
}

#[test]
fn the_same_shortage_stays_one_incident_when_the_tasks_wait_at_other_schedulers() {
    assert_eq!(incidents_of_the_instance(&[&[5, 0, 0], &[0, 1, 4], &[0, 0, 7], &[3, 3, 3]]), [0, 1, 1, 1]);
    let first = schedulers(0, &[5, 0], None);
    let second = schedulers(5, &[1, 4], Some(&first.checkpoint));
    let [incident] = &second.checkpoint.episodes[..] else { panic!("one shortage is one incident") };
    let Some(DiagnosticReport::OriginalObservation { peers, .. }) = &incident.report else { panic!("the read itself") };
    assert_eq!(peers.len(), 1, "it names both schedulers");
}

#[test]
fn a_shortage_ends_after_fifteen_quiet_minutes_and_the_next_one_is_another_incident() {
    let (many, few, nobody): (&[u64], &[u64], &[u64]) = (&[5, 0], &[0, 3], &[0, 0]);
    let ends = [many, many, nobody, nobody, nobody, many, many];
    assert_eq!(incidents_of_the_instance(&ends), [0, 1, 1, 1, 0, 0, 1]);
    let comes_back = [many, many, nobody, nobody, many, nobody, nobody, nobody];
    assert_eq!(incidents_of_the_instance(&comes_back), [0, 1, 1, 1, 1, 1, 1, 0]);
    let goes_on = [many, many, nobody, few, nobody, nobody, nobody];
    assert_eq!(incidents_of_the_instance(&goes_on), [0, 1, 1, 1, 1, 1, 0], "three who still wait aren't quiet time");
    let of_a_database = [(5, Some(400)), (5, Some(400)), NOBODY, NOBODY, NOBODY].map(|waits| queue(NOBODY, waits));
    assert_eq!(incidents(&of_a_database), [0, 1, 1, 1, 0]);
}

#[test]
fn a_read_that_doesnt_see_the_shortage_any_more_leaves_it_uncertain_at_once() {
    let first = schedulers(0, &[5, 0], None);
    let seen = schedulers(5, &[5, 0], Some(&first.checkpoint)).checkpoint;
    assert_eq!(seen.episodes[0].lifecycle, DiagnosticLifecycle::Active);
    for (is_all, what) in [(true, "nobody waits"), (false, "a part of the schedulers is unknown")] {
        let next = of_schedulers(10, &[0, 0], is_all, Some(&seen)).checkpoint;
        assert_eq!(next.episodes[0].lifecycle, DiagnosticLifecycle::Uncertain, "{what}");
    }
}

#[test]
fn a_part_of_the_schedulers_neither_ends_nor_confirms_a_shortage() {
    let parts = |reads: &[(&[u64], bool)]| {
        open_after(reads, |minute, (waiting, is_all), before| of_schedulers(minute, waiting, *is_all, before))
    };
    let (many, nobody): (&[u64], &[u64]) = (&[5, 0], &[0, 0]);
    let part = (nobody, false);
    assert_eq!(parts(&[(many, true), (many, true), part, part, part, part, (nobody, true)]), [0, 1, 1, 1, 1, 1, 0]);
    assert_eq!(parts(&[(many, true), (many, false), (many, false)]), [0, 0, 0]);
    assert_eq!(parts(&[(many, true), part, (many, true)]), [0, 0, 1], "the last complete read before showed it too");
}

#[test]
fn a_server_with_very_many_schedulers_lists_the_longest_queues_and_says_so() {
    let waiting: Vec<_> = (1..=300).collect();
    let first = schedulers(0, &waiting, None);
    let second = schedulers(5, &waiting, Some(&first.checkpoint));
    let [incident] = &second.checkpoint.episodes[..] else { panic!("one shortage is one incident") };
    let Some(DiagnosticReport::OriginalObservation { observation, peers, left_out, .. }) = &incident.report else {
        panic!("the read itself")
    };
    let listed: Vec<_> = std::iter::once(observation).chain(peers).map(|row| row.row_ordinal).collect();
    assert_eq!(listed, (172..300).collect::<Vec<_>>(), "in the order of the read");
    assert_eq!(*left_out, 172);
    assert!(incident.native_guidance().signal_reasons.contains(&shortened_list(128, 172)));
}

#[test]
fn the_schedulers_of_a_pool_are_one_queue_of_the_pool_in_one_process() {
    let first = of_a_pool(0, &[3, 0, 2], "start", None);
    assert!(first.checkpoint.episodes.is_empty());
    let second = of_a_pool(5, &[3, 0, 2], "start", Some(&first.checkpoint));
    let [incident] = &second.checkpoint.episodes[..] else { panic!("one shortage is one incident") };
    let pool = pool::fixture::authority(&at(0), &at(0)).before.pool;
    assert_eq!(incident.scope.target, CollectionTarget::Shared(pool));
    assert_eq!(incident.scope.measurement_scope, MeasurementScope::Pool);

    let restarted = of_a_pool(5, &[3, 0, 2], "another start", Some(&first.checkpoint));
    assert!(restarted.checkpoint.episodes.is_empty(), "the first read of a new process");

    let quiet = of_a_pool(20, &[0, 0, 0], "start", Some(&second.checkpoint));
    assert!(quiet.checkpoint.episodes.iter().all(|incident| incident.lifecycle.has_ended()));
}

/// Nobody polls a pool by itself. Its own read says when the process was started that it found.
#[test]
fn a_restart_ends_the_shortage_of_the_old_process_and_the_new_one_has_its_own() {
    let first = of_a_pool(0, &[3, 0, 2], "start", None);
    let second = of_a_pool(5, &[3, 0, 2], "start", Some(&first.checkpoint));
    let old = &second.checkpoint.episodes[0].id;

    let unproven = of_a_pool(10, &[0, 0, 0], "another start", Some(&second.checkpoint));
    let goes_on = unproven.checkpoint.episodes.iter().all(|incident| !incident.lifecycle.has_ended());
    assert!(goes_on, "the read doesn't say when the process was started");

    let since = ("another start", Some(7));
    let restarted = of_a_pool_since(10, &[3, 0, 2], since, Some(&second.checkpoint));
    let [revision] = &restarted.revisions[..] else { panic!("only the old one ended") };
    assert_eq!((&revision.episode.id, revision.episode.lifecycle), (old, DiagnosticLifecycle::Resolved));
    let Some(DiagnosticRecoveryProof::ServerRestarted { at: ended, .. }) = &revision.episode.recovery else {
        panic!("the restart is what ended it")
    };
    assert_eq!(*ended, UtcInstant::parse(&at(7)).unwrap());

    let next = of_a_pool_since(15, &[3, 0, 2], since, Some(&restarted.checkpoint));
    let open: Vec<_> = next.checkpoint.episodes.iter().filter(|incident| !incident.lifecycle.has_ended()).collect();
    let [new] = &open[..] else { panic!("the new process has a shortage too") };
    assert_ne!(new.id, *old);
}

#[test]
fn a_poll_of_the_new_process_ends_the_shortage_that_another_read_of_the_database_had_seen() {
    let seen = read(5, queue(NOBODY, (1, Some(1_000))), None).checkpoint;
    let (mut source, mut input, _) = super::frame(20, vec![], true);
    source.target = seen.episodes[0].scope.target.clone();
    source.partition =
        SourcePartition::InstanceLocal { member: Some(instance()), epoch: Some("another startup".into()) };
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("a poll") };
    snapshot.epoch = Some("another startup".into());
    snapshot.database_writable = Some(true);
    (snapshot.at, snapshot.observed_from, snapshot.observed_until) = (at(10), at(10), at(10));
    let started = UtcInstant::parse(&at(7)).unwrap();
    snapshot.coverage = snapshot.coverage.clone().with_server_start(Some(started.clone()));
    input.source_scope_id = source.captured_range().unwrap().scope_id;
    input.capture.revision =
        Some(CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: "20".into() });
    let policy = ActivityPolicy::default();
    let next = observe_diagnostic_activity(&source, &input, &[], Some(&seen), &policy, &at(10)).unwrap();
    let [revision] = &next.revisions[..] else { panic!("one shortage") };
    let proof = DiagnosticRecoveryProof::ServerRestarted { capture: input, at: started };
    assert_eq!((revision.episode.lifecycle, &revision.episode.recovery), (DiagnosticLifecycle::Resolved, &Some(proof)));
}
