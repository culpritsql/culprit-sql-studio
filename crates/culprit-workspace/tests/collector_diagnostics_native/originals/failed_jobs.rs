//! A job that failed, was repaired and failed again. The list of a busy server reaches back an hour or two, so the good run
//! of the morning is no longer in it the next night.
use super::{
    moments::{before, counted, moments},
    *,
};
use crate::capture_fixtures::MssqlFact;
use crate::capture_fixtures::{
    jobs::{JobsCase, jobs_evidence},
    mssql_agent_jobs::{MssqlAgentJobsCase, mssql_agent_jobs_evidence},
};
use culprit_core::Observation;
use culprit_model::UtcInstant;
use culprit_mssql::agent_jobs::{HISTORY, JOBS};
use culprit_postgres_knowledge::{
    facts::PostgresFact,
    timescale::jobs::evidence::{
        TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE, TimescaleJobLastRun, TimescaleJobRunVisibility,
        TimescaleJobTimestamp,
    },
};
use std::collections::BTreeMap;

type Read = (CollectionDescription, Vec<TelemetryRecord>);

const BACKUP: &str = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb";
const CLEANUP: &str = "aaaaaaaa-1111-2222-3333-cccccccccccc";

/// One run in the Agent's history. Its number counts on with every run of the server.
#[derive(Clone, Copy)]
struct Run {
    job: &'static str,
    number: u32,
    /// The day of the month, the hour and the minute at which it began.
    at: (u32, u32, u32),
    went_well: bool,
}

fn failed(number: u32, day: u32, hour: u32) -> Run {
    Run { job: BACKUP, number, at: (day, hour, 0), went_well: false }
}

fn good(number: u32, day: u32, hour: u32) -> Run {
    Run { went_well: true, ..failed(number, day, hour) }
}

/// What a server's Agent showed when it was read at this day and hour.
fn agent(server: &str, jobs: &[&str], runs: &[Run], day: u32, hour: u32) -> Read {
    let (mut source, rows) = mssql_agent_jobs_evidence(MssqlAgentJobsCase::Failed);
    let at = UtcInstant::parse(&format!("2026-11-{day}T{hour:02}:30:00Z")).unwrap();
    let mut read = Vec::new();
    for record in &rows {
        match &record.operational().unwrap().body {
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentJob(shown))) => {
                read.extend(jobs.iter().map(|id| {
                    let mut job = shown.clone();
                    (job.job_id, job.observed_at, job.activity) = ((*id).into(), at.clone(), None);
                    let key = job.key().unwrap();
                    let body = ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentJob(job)));
                    Observation::sample(JOBS, key, body)
                }));
            }
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentHistory(shown))) => {
                read.extend(runs.iter().map(|run| {
                    let mut history = shown.clone();
                    let (day, hour, minute) = run.at;
                    (history.job_id, history.observed_at) = (run.job.into(), at.clone());
                    (history.instance_id, history.step_id) = (run.number.to_string(), "0".into());
                    history.run_status = i32::from(run.went_well);
                    history.run_date = format!("202611{day}");
                    history.run_time = (hour * 10_000 + minute * 100).to_string();
                    let key = history.key().unwrap();
                    let body = ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentHistory(history)));
                    Observation::sample(HISTORY, key, body)
                }));
            }
            _ => {}
        }
    }
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
        panic!("one instance")
    };
    member.native = NativeIdentity::new(server).qualified("kind", "sql-server-instance");
    source.target = CollectionTarget::Shared(member.clone());
    let until = at.datetime() + chrono::TimeDelta::seconds(1);
    observed(source, read, at.as_str(), &until.to_rfc3339(), |name| name == JOBS)
}

/// The snapshot with these rows and times. The sources for which `is_complete` says so show everything that they have.
fn observed(
    mut source: CollectionDescription,
    rows: Vec<Observation>,
    from: &str,
    until: &str,
    is_complete: impl Fn(&str) -> bool,
) -> Read {
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    snapshot.records = rows.len() as u32;
    (snapshot.observed_from, snapshot.observed_until) = (from.into(), until.into());
    for coverage in &mut snapshot.sources {
        let count = rows.iter().filter(|row| row.source == coverage.source).count() as u32;
        *coverage = StateSourceCoverage::observed(coverage.source.clone(), count, is_complete(&coverage.source));
    }
    (source, rows.into_iter().map(TelemetryRecord::Operational).collect())
}

/// What the collector knows of one server between two reads, and the incidents that the archive has of all servers.
#[derive(Default)]
struct Server {
    checkpoint: Option<DiagnosticCheckpoint>,
    reads: usize,
}

type Archive = BTreeMap<String, DiagnosticEpisode>;

impl Server {
    /// The incident that this read opened, or in which it counted on.
    fn read(&mut self, archive: &mut Archive, (source, rows): Read) -> Option<DiagnosticEpisode> {
        self.reads += 1;
        let id = format!("read-{}", self.reads);
        let update = observe_knowing(&source, &rows, self.checkpoint.as_ref(), archive, &id);
        assert!(update.refusals.is_empty(), "{:?}", update.refusals);
        assert!(update.checkpoint.is_valid());
        self.checkpoint = Some(update.checkpoint);
        let [revision] = &update.revisions[..] else {
            assert!(update.revisions.is_empty(), "one job failed");
            return None;
        };
        let episode = revision.episode.clone();
        archive.insert(episode.original_group_key().unwrap().unwrap(), episode.clone());
        Some(episode)
    }
}

/// The incident of the run before is another one.
fn is_new(episode: &DiagnosticEpisode, earlier: &DiagnosticEpisode) -> bool {
    let named = before(episode).is_some_and(|(id, _)| id == earlier.id);
    assert_eq!(named, episode.id != earlier.id, "a new incident names the one before it");
    named
}

#[test]
fn a_job_that_was_repaired_and_fails_the_next_night_has_a_new_incident() {
    let (mut server, mut archive) = (Server::default(), Archive::new());
    let first = server.read(&mut archive, agent("one", &[BACKUP], &[failed(10, 15, 3)], 15, 3)).unwrap();
    assert_eq!(counted(&first).0, 1);
    // Somebody repaired it. Only this read shows it, and nothing about the incident changes.
    assert_eq!(server.read(&mut archive, agent("one", &[BACKUP], &[failed(10, 15, 3), good(20, 15, 9)], 15, 9)), None);
    let next = server.read(&mut archive, agent("one", &[BACKUP], &[failed(900, 16, 3)], 16, 3)).unwrap();
    assert!(is_new(&next, &first));
    assert_eq!((counted(&next).0, moments(&next).has_gap), (1, false));
    // The same failure read again is no news.
    assert_eq!(server.read(&mut archive, agent("one", &[BACKUP], &[failed(900, 16, 3)], 16, 4)), None);
}

#[test]
fn a_job_that_fails_every_night_stays_one_incident() {
    let (mut server, mut archive) = (Server::default(), Archive::new());
    let nights: Vec<_> = (0..5).map(|night| failed(10 + night, 15 + night, 3)).collect();
    let first = server.read(&mut archive, agent("one", &[BACKUP], &nights[..1], 15, 3)).unwrap();
    for night in 1..5 {
        let read = agent("one", &[BACKUP], &nights[..=night], 15 + night as u32, 3);
        let again = server.read(&mut archive, read).unwrap();
        assert!(!is_new(&again, &first));
        assert_eq!((counted(&again).0, moments(&again).has_gap), (night as u32 + 1, false));
    }
}

#[test]
fn a_job_that_goes_on_and_off_every_minute_is_one_incident_with_its_count() {
    let (mut server, mut archive) = (Server::default(), Archive::new());
    let mut incidents = Vec::new();
    // Fourteen hours, and each read has the runs of its last hour.
    for hour in 0..14 {
        let runs = (0..60).map(|minute| Run {
            job: BACKUP,
            number: 1 + hour * 60 + minute,
            at: (15, hour, minute / 2),
            went_well: minute % 2 == 1,
        });
        let read = agent("one", &[BACKUP], &runs.collect::<Vec<_>>(), 15, hour);
        incidents.push(server.read(&mut archive, read).unwrap());
    }
    assert!(incidents.iter().all(|incident| incident.id == incidents[0].id));
    assert_eq!(counted(&incidents[13]).0, 14 * 30);
}

#[test]
fn a_gap_between_two_failures_keeps_the_incident_and_says_so() {
    let (mut server, mut archive) = (Server::default(), Archive::new());
    let first = server.read(&mut archive, agent("one", &[BACKUP], &[failed(10, 15, 3)], 15, 3)).unwrap();
    let again = server.read(&mut archive, agent("one", &[BACKUP], &[failed(900, 16, 3)], 16, 3)).unwrap();
    assert!(!is_new(&again, &first));
    assert_eq!((counted(&again).0, moments(&again).has_gap), (2, true));
    // Once it is said, it stays.
    let later = server.read(&mut archive, agent("one", &[BACKUP], &[failed(950, 16, 4)], 16, 4)).unwrap();
    assert_eq!((later.id == first.id, counted(&later).0, moments(&later).has_gap), (true, 3, true));
}

#[test]
fn the_same_job_on_two_servers_is_repaired_on_one_of_them() {
    let mut archive = Archive::new();
    let mut servers = [("one", Server::default()), ("other", Server::default())];
    let mut first = Vec::new();
    for (name, server) in &mut servers {
        first.push(server.read(&mut archive, agent(name, &[BACKUP], &[failed(10, 15, 3)], 15, 3)).unwrap());
    }
    assert_ne!(first[0].id, first[1].id);
    let morning = [vec![good(20, 15, 9)], vec![]];
    for ((name, server), runs) in servers.iter_mut().zip(&morning) {
        assert_eq!(server.read(&mut archive, agent(name, &[BACKUP], runs, 15, 9)), None);
    }
    let night = [failed(10, 15, 3), failed(900, 16, 3)];
    let next: Vec<_> = servers
        .iter_mut()
        .map(|(name, server)| server.read(&mut archive, agent(name, &[BACKUP], &night, 16, 3)).unwrap())
        .collect();
    assert!(is_new(&next[0], &first[0]));
    assert!(!is_new(&next[1], &first[1]), "nobody repaired it there");
}

/// How much failed work the collector remembers.
fn remembered(server: &Server) -> usize {
    let recorded = &server.checkpoint.as_ref().unwrap().recorded;
    recorded.iter().filter(|one| one.crowd().is_none()).count()
}

#[test]
fn a_deleted_job_leaves_the_memory_of_the_collector() {
    let (mut server, mut archive) = (Server::default(), Archive::new());
    let both = [failed(10, 15, 3), Run { job: CLEANUP, ..failed(11, 15, 4) }];
    for (place, run) in both.iter().enumerate() {
        server.read(&mut archive, agent("one", &[BACKUP, CLEANUP], &[*run], 15, 3 + place as u32)).unwrap();
    }
    assert_eq!(remembered(&server), 2);
    // This login sees only a part of the jobs.
    let (mut source, rows) = agent("one", &[CLEANUP], &[], 15, 5);
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    let jobs = snapshot.sources.iter_mut().find(|coverage| coverage.source == JOBS).unwrap();
    *jobs = StateSourceCoverage::observed(JOBS.into(), 1, false);
    assert_eq!(server.read(&mut archive, (source, rows)), None);
    assert_eq!(remembered(&server), 2);
    assert_eq!(server.read(&mut archive, agent("one", &[CLEANUP], &[], 15, 6)), None);
    assert_eq!(remembered(&server), 1);
}

/// TimescaleDB's list of the jobs says when each of them went well the last time. Its history has only the failed runs.
fn timescale(failures: &[(u32, u32)], last_good: Option<(u32, u32)>, day: u32, hour: u32) -> Read {
    let time = |(day, hour): (u32, u32)| format!("2026-11-{day}T{hour:02}:00:00Z");
    let (mut source, rows) = jobs_evidence(JobsCase::Failed);
    let from = format!("2026-11-{day}T{hour:02}:30:00Z");
    let until = format!("2026-11-{day}T{hour:02}:30:01Z");
    let mut read = Vec::new();
    for record in &rows {
        match &record.operational().unwrap().body {
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobState(shown))) => {
                let mut job = shown.clone();
                job.observed_at = from.clone();
                job.statistics.as_mut().unwrap().last_successful_finish =
                    Some(last_good.map_or(TimescaleJobTimestamp::NegativeInfinity, |good| {
                        TimescaleJobTimestamp::Finite { at: time(good) }
                    }));
                let key = job.key().unwrap();
                let body = ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobState(job)));
                read.push(Observation::sample(TIMESCALE_JOBS_SOURCE, key, body));
            }
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobRun(shown))) => {
                read.extend(failures.iter().enumerate().map(|(place, &at)| {
                    let mut run = shown.clone();
                    run.position = place as u32 + 1;
                    run.native_run_id = Some(format!("{}{:02}", at.0, at.1));
                    (run.observed_at, run.started_at, run.finished_at) = (until.clone(), time(at), Some(time(at)));
                    let key = run.key().unwrap();
                    let body = ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobRun(run)));
                    Observation::sample(TIMESCALE_JOB_RUNS_SOURCE, key, body)
                }));
            }
            _ => {}
        }
    }
    let SourceObservation::Snapshot { scope: Some(scope), .. } = &mut source.observation else { panic!("a scope") };
    let EngineFact::Postgres(PostgresFact::TimescaleJobsScope { metadata }) = scope else {
        panic!("the scope of the jobs")
    };
    metadata.run_window.from = format!("2026-11-{}T{hour:02}:30:00Z", day - 1);
    metadata.run_window.until = from.clone();
    observed(source, read, &from, &until, |name| name != TIMESCALE_JOB_RUNS_SOURCE)
}

#[test]
fn timescale_says_itself_whether_a_job_went_well_between_two_failures() {
    let start = |last_good| {
        let (mut server, mut archive) = (Server::default(), Archive::new());
        let first = server.read(&mut archive, timescale(&[(15, 3)], last_good, 15, 3)).unwrap();
        (server, archive, first)
    };
    // The history of the runs covers one day, so the failure before is no longer in it.
    let night = [(16, 3)];
    let (mut server, mut archive, first) = start(None);
    let next = server.read(&mut archive, timescale(&night, Some((15, 9)), 16, 3)).unwrap();
    assert!(is_new(&next, &first), "somebody repaired it");

    let (mut server, mut archive, first) = start(Some((14, 3)));
    let again = server.read(&mut archive, timescale(&night, Some((14, 3)), 16, 3)).unwrap();
    assert_eq!((is_new(&again, &first), counted(&again).0, moments(&again).has_gap), (false, 2, false));

    // It went well after the second failure, and the server says nothing of the good runs before that one.
    let (mut server, mut archive, first) = start(None);
    let again = server.read(&mut archive, timescale(&night, Some((16, 4)), 16, 5)).unwrap();
    assert_eq!((is_new(&again, &first), counted(&again).0, moments(&again).has_gap), (false, 2, true));
}

/// What a login sees that belongs to no owner. The server leaves the runs out and doesn't say so. The list of the jobs
/// still has the last run of each of them.
fn without_runs(failure: (u32, u32), last_good: Option<(u32, u32)>, day: u32, hour: u32, started: &str) -> Read {
    let (mut source, mut rows) = timescale(&[], last_good, day, hour);
    let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!("one server") };
    *epoch = Some(digest(started.as_bytes()));
    let SourceObservation::Snapshot { scope: Some(scope), .. } = &mut source.observation else { panic!("a scope") };
    let EngineFact::Postgres(PostgresFact::TimescaleJobsScope { metadata }) = scope else {
        panic!("the scope of the jobs")
    };
    metadata.run_visibility = TimescaleJobRunVisibility::JobOwners;
    for record in &mut rows {
        let TelemetryRecord::Operational(row) = record else { panic!("a row of the read") };
        let ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobState(job))) = &mut row.body else {
            continue;
        };
        job.runs_shown = false;
        let last_run = job.statistics.as_mut().unwrap();
        let (day, hour) = failure;
        let at =
            |minute| Some(TimescaleJobTimestamp::Finite { at: format!("2026-11-{day}T{hour:02}:{minute:02}:00Z") });
        (last_run.last_run_started_at, last_run.last_run_finished_at) = (at(0), at(1));
        last_run.last_run_status = Some(TimescaleJobLastRun::Failed);
        row.key = job.key().unwrap();
    }
    (source, rows)
}

#[test]
fn a_failed_job_of_timescale_has_an_incident_even_if_the_login_may_not_see_its_runs() {
    let (mut server, mut archive) = (Server::default(), Archive::new());
    let first = server.read(&mut archive, without_runs((15, 3), None, 15, 3, "first")).unwrap();
    assert_eq!(counted(&first).0, 1);
    assert_eq!(server.read(&mut archive, without_runs((15, 3), None, 15, 4, "first")), None);
    let again = server.read(&mut archive, without_runs((15, 5), None, 15, 5, "first")).unwrap();
    assert_eq!((is_new(&again, &first), counted(&again).0), (false, 2));
    let same = without_runs((15, 5), None, 15, 9, "second");
    assert_eq!(server.read(&mut archive, same), None, "the same failure is no news, not even after a restart");
    let next = server.read(&mut archive, without_runs((16, 3), Some((15, 12)), 16, 3, "second")).unwrap();
    assert!(is_new(&next, &first), "somebody repaired it");
}

/// The history of the runs takes the longest of the three lists. If it isn't there in time, the list of the jobs still says
/// which one failed last, and the same run from the history is no news later.
#[test]
fn a_failed_job_of_timescale_has_one_incident_even_if_its_history_takes_too_long() {
    let late = |hour| {
        let (mut source, mut rows) = without_runs((15, 3), None, 15, hour, "first");
        let SourceObservation::Snapshot { scope: Some(scope), snapshot, .. } = &mut source.observation else {
            panic!("a scope")
        };
        let EngineFact::Postgres(PostgresFact::TimescaleJobsScope { metadata }) = scope else {
            panic!("the scope of the jobs")
        };
        metadata.run_visibility = TimescaleJobRunVisibility::DatabaseOwner;
        let runs = snapshot.sources.iter_mut().find(|coverage| coverage.source == TIMESCALE_JOB_RUNS_SOURCE).unwrap();
        let reason = Ok(culprit_protocol::activity::MissingReason::NotInTime);
        let limit = std::time::Duration::from_secs(1);
        *runs = culprit_protocol::slow_source::gap(&runs.source, &reason, limit, true).unwrap();
        for record in &mut rows {
            let TelemetryRecord::Operational(row) = record else { panic!("a row of the read") };
            if let ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobState(job))) = &mut row.body {
                job.runs_shown = true;
                row.key = job.key().unwrap();
            }
        }
        (source, rows)
    };
    let (mut server, mut archive) = (Server::default(), Archive::new());
    let first = server.read(&mut archive, late(3)).unwrap();
    assert_eq!(counted(&first).0, 1);
    assert_eq!(server.read(&mut archive, late(4)), None);
    // The next history comes in time, and has the run of the same failure.
    let (mut source, mut rows) = timescale(&[(15, 3)], None, 15, 5);
    let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!("one server") };
    *epoch = Some(digest(b"first"));
    for record in &mut rows {
        let TelemetryRecord::Operational(row) = record else { panic!("a row of the read") };
        if let ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobRun(run))) = &mut row.body {
            run.finished_at = Some("2026-11-15T03:01:00Z".into());
            row.key = run.key().unwrap();
        }
    }
    assert_eq!(server.read(&mut archive, (source, rows)), None);
}
