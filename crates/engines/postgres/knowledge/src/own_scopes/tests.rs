use super::*;
use crate::timescale::jobs::evidence::{
    TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE,
    TimescaleJobRunVisibility, TimescaleJobRunWindow, TimescaleJobViewCapability, TimescaleJobViewKind,
    TimescaleJobViewState,
};
use culprit_model::{DatabaseIdentity, SourceContinuity, StateSourceCoverage};
use culprit_protocol::{SourcePartition, own_rows::test_support::SavedRead};
use std::convert::Infallible;

type Fact = PostgresFact<(), (), (), (), (), ()>;
type Read = SavedRead<Infallible>;

const AT: &str = "2026-01-02T03:04:00Z";

/// A database without TimescaleDB has nothing to list.
fn jobs() -> Fact {
    let kinds = [
        TimescaleJobViewKind::Jobs,
        TimescaleJobViewKind::Statistics,
        TimescaleJobViewKind::History,
        TimescaleJobViewKind::Errors,
        TimescaleJobViewKind::ContinuousAggregates,
    ];
    let missing = |kind| TimescaleJobViewCapability { kind, state: TimescaleJobViewState::Missing, identity: None };
    let metadata = TimescaleJobsMetadata {
        extension: None,
        views: kinds.map(missing).to_vec(),
        run_view: None,
        run_visibility: TimescaleJobRunVisibility::Unknown,
        successful_runs_logged: None,
        run_window: TimescaleJobRunWindow { from: "2026-01-01T03:04:00Z".into(), until: AT.into() },
        database_writable: Some(true),
    };
    Fact::TimescaleJobsScope { metadata: Box::new(metadata) }
}

fn saved() -> Read {
    let sources = [TIMESCALE_JOBS_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE];
    SavedRead {
        target: DatabaseIdentity::server(crate::ID, "demo", "db.example.test", 5432, None).into(),
        partition: SourcePartition::InstanceLocal { member: None, epoch: Some("run-of-the-server".into()) },
        source: TIMESCALE_JOBS_SOURCE.into(),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Jobs,
            observed_from: AT.into(),
            observed_until: "2026-01-02T03:04:01Z".into(),
            records: 0,
            sources: sources.map(|source| StateSourceCoverage::observed(source.into(), 0, true)).to_vec(),
        },
        continuity: SourceContinuity::Unverified,
        bare: false,
    }
}

#[test]
fn a_read_of_the_jobs_answers_only_a_question_about_all_of_them() {
    let answers = |fact: &Fact, read: &Read, selected: Selected<'_, (), Fact>| {
        fact.matches_selection_scope(read, &read.snapshot, &CollectionSubject::Database, selected)
    };
    let (own, read) = (jobs(), saved());
    assert!(answers(&own, &read, Selected::Everything));
    assert!(!answers(&own, &read, Selected::Target(&own)), "nobody can choose one job");
    assert!(!answers(&Fact::ReadableSecondaryRecoveryScope, &read, Selected::Everything));
    let mut elsewhere = saved();
    elsewhere.source = "pg_stat_activity".into();
    assert!(!answers(&own, &elsewhere, Selected::Everything));
    let mut nameless = saved();
    nameless.partition = SourcePartition::Target;
    assert!(!answers(&own, &nameless, Selected::Everything), "a job belongs to a run of the server");
}

#[test]
fn a_scope_of_the_jobs_covers_only_a_whole_read_of_them() {
    let covers = |fact: &Fact, read: &Read| fact.snapshot_scope_covers_request(&read.snapshot);
    assert!(covers(&jobs(), &saved()));
    assert!(!covers(&Fact::ReadableSecondaryRecoveryScope, &saved()));
    type Change = fn(&mut Read);
    let others: [(&str, Change); 3] = [
        ("the settings", |read| read.snapshot.dataset = DatasetFields::Settings),
        ("a clock that runs backwards", |read| read.snapshot.observed_until = "2026-01-02T03:03:00Z".into()),
        ("without the runs", |read| drop(read.snapshot.sources.remove(1))),
    ];
    for (name, change) in others {
        let mut read = saved();
        change(&mut read);
        assert!(!covers(&jobs(), &read), "{name}");
    }
}
