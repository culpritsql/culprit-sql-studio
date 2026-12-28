//! Which job records reach the timeline, and which saved events still belong to them.
use super::*;
use culprit_model::{
    UtcInstant,
    reports::jobs::{JobExecutionReference, JobSubject, JobTimeline},
};
use serde::Serialize;

const SOURCE: &str = "scheduler-runs";
const STARTED: &str = "2026-10-01T00:00:00Z";
const ENDED: &str = "2026-10-01T00:05:00Z";

/// A run that the scheduler can tell apart by its number.
#[derive(Clone, Debug, PartialEq, Serialize)]
struct Run {
    number: u32,
    active: bool,
}

impl NativeJobIdentity for Run {
    fn subject(&self) -> Option<JobSubject<'_>> {
        Some(JobSubject {
            id: "nightly".into(),
            kind: if self.active { JobExecutionKind::ActiveWindow } else { JobExecutionKind::Run },
            timeline: if self.active { JobTimeline::ObservedActive } else { JobTimeline::RecordedStart(STARTED) },
        })
    }
}

#[derive(Clone)]
struct Clock;

impl ExecutionTime for Clock {
    fn utc_window(&self) -> Option<(&str, Option<&str>)> {
        Some((STARTED, Some(ENDED)))
    }
    fn active_window_bounds(&self) -> Option<(&str, &str)> {
        Some((STARTED, ENDED))
    }
}

type Record = JobExecution<Run, Clock, ()>;

fn read() -> JobAcquisitionReference {
    JobAcquisitionReference {
        target_id: digest(b"target"),
        member_id: Some(digest(b"member")),
        process_generation: Some(digest(b"process")),
        namespace: digest(b"namespace"),
        observed_from: STARTED.into(),
        observed_until: ENDED.into(),
    }
}

fn run(number: u32, change: impl FnOnce(&mut Record)) -> Record {
    let mut record = JobExecution {
        reference: JobExecutionReference {
            acquisition: read(),
            source: SOURCE.into(),
            observation_key: digest(&number.to_le_bytes()),
            native: Run { number, active: false },
        },
        status: JobExecutionStatus::Failed,
        label: None,
        time: Clock,
        diagnostics: (),
        placement: JobExecutionPlacement::Utc,
    };
    change(&mut record);
    record
}

fn active(number: u32) -> Record {
    run(number, |record| {
        record.reference.native.active = true;
        record.status = JobExecutionStatus::InProgress;
        record.placement = JobExecutionPlacement::SourceQualifiedWindow;
    })
}

fn active_event(job: &str) -> Option<(culprit_model::i18n::Message, culprit_model::i18n::Message)> {
    Some((
        culprit_model::i18n::Message::from(format!("Job {job} observed active")),
        culprit_model::i18n::Message::from("Observed active in this window."),
    ))
}

fn projected(records: Vec<Record>, maximum: usize) -> JobExecutionProjection<Run, Clock, ()> {
    let count = records.len();
    let coverage = [StateSourceCoverage::collected(SOURCE.into(), count as u32)];
    project(records, &coverage, std::iter::repeat_n(SOURCE, count), true, maximum, active_event).unwrap()
}

/// The totals are counted before the list is cut.
#[test]
fn what_is_left_out_of_the_list_is_still_counted() {
    let shown = projected(vec![run(1, |_| ()), run(2, |_| ()), active(3)], 1);
    assert_eq!((shown.entries.len(), shown.events.len()), (1, 3));
    let assessment = shown.assessment;
    assert_eq!((assessment.run_records, assessment.active_window_records, assessment.omitted_entries), (2, 1, 2));
    assert_eq!((assessment.utc_placed_records, assessment.unplaced_records), (3, 0));
}

/// Two records under one identity can't both be that run, so neither is put on the timeline.
#[test]
fn a_run_recorded_twice_isnt_placed() {
    let shown = projected(vec![run(1, |_| ()), run(1, |_| ()), run(2, |_| ())], 9);
    assert_eq!(shown.events.len(), 1);
    let placed: Vec<_> = shown.entries.iter().map(|entry| entry.placement).collect();
    let twice = JobExecutionPlacement::AmbiguousNativeIdentity;
    assert_eq!(placed, [twice, twice, JobExecutionPlacement::Utc]);
}

#[test]
fn an_event_says_whether_the_run_ended_or_was_seen_running() {
    let shown = projected(vec![run(1, |_| ()), active(2)], 9);
    let titles: Vec<_> = shown.events.iter().map(|event| event.title.to_string()).collect();
    assert!(titles.iter().all(|title| title.contains("nightly")), "{titles:?}");
    assert_ne!(titles[0], titles[1]);
    assert!(shown.events.iter().all(|event| event.until.as_deref().is_some_and(|until| same_instant(until, ENDED))));
}

/// The sources have to be named, and hold no more records than one read may bring.
#[test]
fn a_read_beyond_its_bounds_is_refused() {
    let covered = |sources: usize, records: usize| {
        let sources: Vec<_> =
            (0..sources).map(|at| StateSourceCoverage::collected(format!("source-{at}"), records as u32)).collect();
        source_coverage(&sources, std::iter::repeat_n("source-0", records)).map(|sources| sources.len()).ok()
    };
    assert_eq!(covered(0, 0), None);
    assert_eq!(covered(MAX_JOB_EXECUTION_SOURCES, 1), Some(MAX_JOB_EXECUTION_SOURCES));
    assert_eq!(covered(MAX_JOB_EXECUTION_SOURCES + 1, 1), None);
    assert_eq!(covered(1, MAX_JOB_EXECUTION_RECORDS), Some(1));
    assert_eq!(covered(1, MAX_JOB_EXECUTION_RECORDS + 1), None);
    let named = [StateSourceCoverage::collected("source-0".into(), 1)];
    assert!(source_coverage(&named, ["another"].into_iter()).is_err(), "no source brought this record");

    let qualified = |records: usize| qualify_entries(&mut vec![run(1, |_| ()); records]).is_ok();
    assert!(qualified(MAX_JOB_EXECUTION_RECORDS));
    assert!(!qualified(MAX_JOB_EXECUTION_RECORDS + 1));
}

/// A saved event is the record's own only when every part of where and when it was read agrees.
#[test]
fn an_event_matches_the_record_it_came_from() {
    let events = projected(vec![run(1, |_| ()), active(2)], 9).events;
    let matches = |read: &JobAcquisitionReference, records: Vec<Record>, events: &[ChangeEvent<Run>]| {
        matches_events(read, records, &events.iter().collect::<Vec<_>>()).unwrap()
    };
    let records = || vec![run(1, |_| ()), active(2)];
    assert!(matches(&read(), records(), &events));

    // The same instant may be written with another offset.
    let same = JobAcquisitionReference {
        observed_from: "2026-10-01T02:00:00+02:00".into(),
        observed_until: "2026-10-01T02:05:00+02:00".into(),
        ..read()
    };
    assert!(matches(&same, records(), &events));

    let other = || digest(b"another");
    for (part, elsewhere) in [
        ("target", JobAcquisitionReference { target_id: other(), ..read() }),
        ("member", JobAcquisitionReference { member_id: Some(other()), ..read() }),
        ("process", JobAcquisitionReference { process_generation: Some(other()), ..read() }),
        ("namespace", JobAcquisitionReference { namespace: other(), ..read() }),
        ("start", JobAcquisitionReference { observed_from: ENDED.into(), ..read() }),
        ("end", JobAcquisitionReference { observed_until: STARTED.into(), ..read() }),
    ] {
        assert!(!matches(&elsewhere, records(), &events), "another {part}");
    }
    let changed = |change: fn(&mut Record)| vec![run(1, change), active(2)];
    assert!(!matches(&read(), changed(|record| record.status = JobExecutionStatus::Succeeded), &events));
    assert!(!matches(&read(), changed(|record| record.reference.native.number = 9), &events));
    assert!(!matches(&read(), changed(|record| record.placement = JobExecutionPlacement::NativeLocal), &events));
    assert!(!matches(&read(), vec![active(2)], &events), "the record is gone");

    let edited = |change: fn(&mut ChangeEvent<Run>)| {
        let mut events = events.clone();
        change(&mut events[0]);
        events
    };
    assert!(!matches(&read(), records(), &edited(|event| event.until = None)));
    assert!(!matches(&read(), records(), &edited(|event| event.until = Some("2026-10-01T00:06:00Z".into()))));
    assert!(!matches(&read(), records(), &edited(|event| event.job_execution = None)));
    // The time may be saved with another offset. The event's identity is stamped in UTC.
    const OFFSET: &str = "2026-10-01T02:00:00+02:00";
    assert!(matches(&read(), records(), &edited(|event| event.at = OFFSET.into())));
    assert!(!matches(
        &read(),
        records(),
        &edited(|event| {
            event.id = event.id.replace(&event.at, OFFSET);
            event.at = OFFSET.into();
        })
    ));
}

#[test]
fn only_a_record_with_a_known_identity_has_a_state_and_a_time() {
    let placed = |placement, status| {
        super::placement(&run(1, |record| (record.placement, record.status) = (placement, status))).unwrap()
    };
    let started = Some(UtcInstant::parse(STARTED).unwrap());
    use JobExecutionPlacement::{AmbiguousNativeIdentity, NativeLocal, Utc};
    assert_eq!(placed(Utc, JobExecutionStatus::Failed), (Some(JobState::Failed), started.clone()));
    assert_eq!(placed(Utc, JobExecutionStatus::Retry), (None, started));
    assert_eq!(placed(NativeLocal, JobExecutionStatus::Succeeded), (Some(JobState::Succeeded), None));
    assert_eq!(placed(AmbiguousNativeIdentity, JobExecutionStatus::Failed), (None, None));
}
