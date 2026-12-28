//! An engine that nobody has yet, with a scheduler of its own. The report asks only what the form names.
use super::*;
use culprit_check_kit::{
    own_schedule::{OwnRun, ScheduleRead},
    test_support::profile::{self, PROFILE},
};
use culprit_model::{
    DatabaseIdentity, JobEntryRow, JobExecutionStatus, MeasurementScope, Roster, SectionEntry, SourceState, message,
    reports::jobs::{JobEntry, JobEntryKind, JobExecutionKind, JobExecutionPlacement, JobSubject, JobTimeline, UtcRun},
};
use culprit_protocol::{
    ObservedSample, ObservedSourceId, SourcePartition,
    own_rows::SharedBody,
    scheduler::{SchedulerMetadata, SchedulerSnapshot},
};
use serde::Serialize;

const PLANS: &str = "tide-plans";
const TURNS: &str = "tide-turns";
const FROM: &str = "2026-10-01T00:00:00Z";
const UNTIL: &str = "2026-10-01T00:05:00Z";

struct Row {
    source: ObservedSourceId,
    key: String,
    /// The number of the turn. A plan has none.
    turn: Option<u32>,
}

impl StoredRow for Row {
    fn sample(&self) -> ObservedSample<'_> {
        ObservedSample::plain(&self.source, &self.key, MeasurementScope::Server)
    }
    fn is_valid(&self) -> bool {
        true
    }
    fn shared_body(&self) -> Option<SharedBody<'_>> {
        None
    }
}

/// How the harbour was set up when its scheduler was read.
struct Harbour(&'static str);

impl SchedulerMetadata<Row> for Harbour {
    fn accepts_snapshot(snapshot: &SchedulerSnapshot<Self, Row>, read_complete: bool) -> bool {
        let recorded: u32 = snapshot.sources.iter().map(|source| source.records).sum();
        !read_complete || recorded as usize == snapshot.observations.len()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
struct Turn(u32);

impl NativeJobIdentity for Turn {
    fn subject(&self) -> Option<JobSubject<'_>> {
        Some(JobSubject { id: "tide".into(), kind: JobExecutionKind::Run, timeline: JobTimeline::RecordedStart(FROM) })
    }
}

impl ExecutionTime for UtcRun {
    fn utc_window(&self) -> Option<(&str, Option<&str>)> {
        Some((&self.started_at, self.reported_until.as_deref()))
    }
    fn active_window_bounds(&self) -> Option<(&str, &str)> {
        None
    }
}

enum Fact {
    Schedule { snapshot: Box<SchedulerSnapshot<Harbour, Row>>, read_complete: bool },
    Weather,
}

impl OwnSchedule<Row> for Fact {
    type Metadata = Harbour;
    type Identity = Turn;
    type Time = UtcRun;
    type Diagnostics = &'static str;

    fn schedule(&self) -> Option<ScheduleRead<'_, Harbour, Row>> {
        let Self::Schedule { snapshot, read_complete } = self else { return None };
        Some(ScheduleRead { snapshot, complete: *read_complete })
    }

    fn namespace(harbour: &Harbour) -> Result<Vec<u8>> {
        Ok(harbour.0.into())
    }

    fn runs<'a>(read: &ScheduleRead<'a, Harbour, Row>) -> Result<Vec<(&'a Row, OwnRun<Self, Row>)>> {
        let run = |turn| OwnRun::<Self, Row> {
            identity: Turn(turn),
            time: UtcRun { started_at: FROM.into(), reported_until: Some(UNTIL.into()) },
            diagnostics: (turn == 1).then_some("ran aground"),
            status: if turn == 1 { JobExecutionStatus::Failed } else { JobExecutionStatus::Succeeded },
            label: None,
            placement: JobExecutionPlacement::Utc,
        };
        Ok(read.snapshot.observations.iter().filter_map(|row| Some((row, run(row.turn?)))).collect())
    }

    fn active_window_event(_: &str) -> Option<(culprit_model::i18n::Message, culprit_model::i18n::Message)> {
        None
    }

    fn report(read: &ScheduleRead<'_, Harbour, Row>, scope: &ReportScope<'_>) -> Result<ScheduleReport> {
        assert!(scope.roster.require(&profile::ID).is_ok() && scope.dialect.quote("tide").is_ok());
        let entry = |row: &Row| {
            JobEntryRow::from_observation(&row.source, &row.key, None, told(), vec![])
                .map(|row| JobEntry { kind: JobEntryKind::RetainedRun, row })
        };
        // The last ones first: the order is the engine's.
        let shown = read.snapshot.observations.iter().rev().take(scope.limit);
        Ok(ScheduleReport {
            title: message!("view.jobs.source.partial").into(),
            summary: message!("view.jobs.limit.read").into(),
            limitations: vec![],
            entries: shown.map(entry).collect::<Result<_>>()?,
        })
    }
}

fn told() -> SectionEntry {
    SectionEntry {
        title: message!("view.jobs.source.partial").into(),
        explanation: message!("view.jobs.limit.read").into(),
        values: vec![],
        investigation: vec![],
        verification: vec![],
    }
}

type Runs<'a> = RecordedRuns<'a, Row, Turn, UtcRun, Option<&'static str>>;

/// One plan and two turns, read in a harbour set up this way.
fn fact(harbour: &'static str) -> Fact {
    let row = |source: &str, at: u8, turn| Row {
        source: ObservedSourceId::new(source),
        key: culprit_model::plan::digest(&[at]),
        turn,
    };
    let snapshot = SchedulerSnapshot {
        context: NativeReadContext {
            target: DatabaseIdentity::server(profile::ID, "harbour", "db.invalid", 1, None).into(),
            partition: SourcePartition::Target,
            observed_from: FROM.into(),
            observed_until: UNTIL.into(),
            database_writable: None,
        },
        metadata: Harbour(harbour),
        sources: vec![StateSourceCoverage::collected(PLANS.into(), 1), StateSourceCoverage::collected(TURNS.into(), 2)],
        observations: vec![row(PLANS, 0, None), row(TURNS, 1, Some(1)), row(TURNS, 2, Some(2))],
    };
    Fact::Schedule { snapshot: Box::new(snapshot), read_complete: true }
}

fn seen<T>(fact: &Fact, limit: usize, read: impl FnOnce(ScheduleView<'_>) -> T) -> T {
    let roster = Roster::new([&PROFILE], &[]).unwrap();
    let dialect = roster.require(&profile::ID).unwrap().dialect();
    read(view(fact, &ReportScope { limit, roster: &roster, dialect }).unwrap())
}

#[test]
fn a_run_keeps_its_row_and_a_plan_is_no_run() {
    let fact = fact("north pier");
    let shown = Runs::of(&fact).unwrap().project(9).unwrap();
    let said: Vec<_> = shown.entries.iter().map(|run| (run.reference.native.0, run.diagnostics)).collect();
    assert_eq!(said, [(1, Some("ran aground")), (2, None)]);
    assert!(shown.entries.iter().all(|run| run.reference.source == TURNS));
    assert_eq!(shown.entries[0].reference.observation_key, culprit_model::plan::digest(&[1]));
    let rows: Vec<_> = shown.assessment.sources.iter().map(|source| source.observed_rows).collect();
    assert_eq!((rows, shown.assessment.run_records), (vec![1, 2], 2), "the plan is a row, but no run");
}

/// What the engine calls its namespace decides whether a saved event is still about the same run.
#[test]
fn an_event_belongs_only_to_the_scheduler_that_recorded_it() {
    let north = fact("north pier");
    let events = Runs::of(&north).unwrap().project(9).unwrap().events;
    let events: Vec<_> = events.iter().collect();
    assert_eq!(events.len(), 2);
    assert!(Runs::of(&north).unwrap().matches_events(&events).unwrap());
    assert!(!Runs::of(&fact("south pier")).unwrap().matches_events(&events).unwrap());
}

#[test]
fn the_rows_are_counted_for_every_engine_alike() {
    let mut fact = fact("north pier");
    let count = |view: ScheduleView<'_>| {
        let states: Vec<_> = view.sources.iter().map(|source| source.state).collect();
        ((view.native_rows, view.observed_rows), view.entries_limited, view.told.entries.len(), states)
    };
    let (whole, part) = (SourceState::Collected, SourceState::Partial);
    assert_eq!(seen(&fact, 3, count), ((3, 3), false, 3, vec![whole, whole]));
    assert_eq!(seen(&fact, 2, count), ((3, 3), true, 2, vec![whole, whole]));
    let first = seen(&fact, 1, |view| view.told.entries[0].row.observation_key.clone());
    assert_eq!(first, culprit_model::plan::digest(&[2]), "the engine says which entry comes first");

    let Fact::Schedule { snapshot, .. } = &mut fact else { unreachable!() };
    snapshot.observations.pop();
    assert!(!fact.schedule().unwrap().is_valid(), "a complete read can't lack a row");
    assert_eq!(seen(&fact, 3, count), ((3, 2), false, 2, vec![whole, part]));
}

#[test]
fn another_fact_of_the_engine_has_no_runs() {
    let roster = Roster::new([&PROFILE], &[]).unwrap();
    let dialect = roster.require(&profile::ID).unwrap().dialect();
    let refused = invalid().message;
    assert_eq!(Runs::of(&Fact::Weather).err().unwrap().message, refused);
    let scope = ReportScope { limit: 9, roster: &roster, dialect };
    assert_eq!(view(&Fact::Weather, &scope).err().unwrap().message, refused);
}
