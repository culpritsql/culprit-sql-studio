use super::*;
use crate::{
    fixtures::job_rows,
    reads::native::jobs::capture_with_objectives,
    timescale::jobs::{
        acquisition::{JobRead, JobRow, JobValue},
        test_support::captured,
    },
};
use culprit_model::ErrorCode;
use culprit_protocol::{CollectionBudget, scheduler::SchedulerOriginal};

#[tokio::test]
async fn a_stored_capture_of_jobs_names_the_run_of_its_server() {
    let mut read = captured().await;
    assert!(read.is_valid());
    read.context.partition = SourcePartition::Target;
    assert!(read.context.is_valid(), "a list of another kind may have this one");
    assert!(!read.is_valid());
}

fn incidents(read: &JobRead) -> usize {
    let original = read.metadata.original(SchedulerOriginal {
        source: TIMESCALE_JOBS_SOURCE,
        target: &read.context.target,
        partition: &read.context.partition,
        observed_from: &read.context.observed_from,
        observed_until: &read.context.observed_until,
        records: read.observations.len() as u32,
        coverage: &read.sources,
    });
    let original = original.unwrap();
    read.observations.iter().filter(|row| original.incident(*row).is_some()).count()
}

/// The login may see the runs of this job, but the list of them could not be read. Then only the list of the jobs still has
/// its failure. With both lists, one failure opens one incident.
#[tokio::test]
async fn a_failed_job_is_told_once_and_also_if_only_the_list_of_the_runs_is_missing() {
    let mut io = job_rows::reader();
    io.replies[3] = Ok(vec![job_rows::state_with(&[
        ("stats_last_run_started_at", Some("2026-11-15T08:59:00Z")),
        ("stats_last_run_finished_at", Some("2026-11-15T09:00:30.000001Z")),
    ])]);
    io.replies[4] = Ok(vec![]);
    let budget = CollectionBudget::default();
    let mut read =
        capture_with_objectives(&mut io, "fixture.invalid", 9, &budget, &Default::default(), None, None).await.unwrap();
    assert_eq!(incidents(&read), 0, "the list of the runs would have it");
    let runs = read.sources.iter_mut().find(|one| one.source == TIMESCALE_JOB_RUNS_SOURCE).unwrap();
    *runs = StateSourceCoverage::unavailable(runs.source.clone(), ErrorCode::Timeout, None);
    assert_eq!(incidents(&read), 1);
}

/// Each number and each time of a job's statistics is checked by itself. One damaged value makes the row unusable, whatever
/// the others say.
#[tokio::test]
async fn one_damaged_value_in_the_statistics_of_a_job_refuses_its_row() {
    let read = captured().await;
    let JobValue::State(state) = read.observations[0].clone().into_parts().1 else { panic!("the jobs come first") };
    let with = |change: &dyn Fn(&mut TimescaleJobStatistics)| {
        let mut state = state.clone();
        change(state.statistics.as_mut().unwrap());
        JobRow::new(JobValue::State(state)).is_ok()
    };
    assert!(with(&|_| {}));
    let damaged = || Some(TimescaleJobTimestamp::Finite { at: "yesterday".into() });
    let number = || Some("many".to_owned());
    let changes: [&dyn Fn(&mut TimescaleJobStatistics); 8] = [
        &|row| row.last_run_started_at = damaged(),
        &|row| row.last_run_finished_at = damaged(),
        &|row| row.last_successful_finish = damaged(),
        &|row| row.next_start = damaged(),
        &|row| row.last_run_duration = Some("1".repeat(129)),
        &|row| row.total_runs = number(),
        &|row| row.total_successes = number(),
        &|row| row.total_failures = number(),
    ];
    for (nth, change) in changes.into_iter().enumerate() {
        assert!(!with(change), "the value {nth} is damaged");
    }
}
