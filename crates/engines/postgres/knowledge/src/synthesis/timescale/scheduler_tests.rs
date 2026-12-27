use crate::{
    fixtures::job_rows,
    reads::native::jobs::capture_with_objectives,
    timescale::jobs::{
        JOBS_SECTION,
        acquisition::{JobRead, JobRow, JobValue},
        evidence::{
            TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOBS_SOURCE, TimescaleContinuousAggregate,
            TimescaleJobViewKind, TimescaleJobViewState, TimescaleOriginal, TimescaleRelationLabel,
        },
        present,
    },
};
use culprit_check_kit::own_schedule::{ReportScope, ScheduleRead};
use culprit_model::{Roster, StateSourceCoverage};
use culprit_postgres_portable::PROFILE;
use culprit_protocol::{CollectionBudget, diagnostic_revision::GoodRun, scheduler::SchedulerOriginal};

async fn captured() -> JobRead {
    capture_with_objectives(
        &mut job_rows::reader(),
        "fixture.invalid",
        9,
        &CollectionBudget::default(),
        &Default::default(),
    )
    .await
    .unwrap()
}

fn original(read: &JobRead) -> TimescaleOriginal<'_> {
    let source = SchedulerOriginal {
        source: TIMESCALE_JOBS_SOURCE,
        target: &read.context.target,
        partition: &read.context.partition,
        observed_from: &read.context.observed_from,
        observed_until: &read.context.observed_until,
        records: read.observations.len() as u32,
        coverage: &read.sources,
    };
    read.metadata.original(source).unwrap()
}

fn add_aggregate(read: &mut JobRead) {
    let kind = TimescaleJobViewKind::ContinuousAggregates;
    let mut identity = read.metadata.view(TimescaleJobViewKind::Jobs).unwrap().identity.clone().unwrap();
    identity.id = "19000".into();
    identity.qualifiers.insert("view".into(), kind.native_name().into());
    let view = read.metadata.views.iter_mut().find(|view| view.kind == kind).unwrap();
    view.state = TimescaleJobViewState::Available;
    view.identity = Some(identity);
    let relation = |name: &str| TimescaleRelationLabel { schema: "app".into(), name: name.into() };
    let aggregate = TimescaleContinuousAggregate {
        position: 1,
        observed_at: job_rows::AT.into(),
        view: relation("daily"),
        source_hypertable: relation("orders"),
        materialization_hypertable: relation("daily_data"),
        owner: "owner".into(),
        materialized_only: false,
        compression_enabled: false,
        granular_refresh_enabled: None,
        materialization: None,
    };
    read.observations.push(JobRow::new(JobValue::Aggregate(Box::new(aggregate))).unwrap());
    let source = TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE;
    *read.sources.iter_mut().find(|s| s.source == source).unwrap() = StateSourceCoverage::collected(source.into(), 1);
    assert!(read.is_valid());
}

#[tokio::test]
async fn retained_policy_context_requires_complete_definitions_and_aggregate_coverage() {
    let mut read = captured().await;
    add_aggregate(&mut read);
    let counts = |snapshot: &JobRead, complete| {
        let catalog = original(snapshot).policy_catalog(complete, snapshot.observations.iter().enumerate());
        (catalog.definitions.len(), catalog.aggregates.len())
    };
    assert_eq!(counts(&read, true), (1, 1));
    assert_eq!(counts(&read, false), (0, 0));
    for (source, expected) in [(TIMESCALE_JOBS_SOURCE, (0, 0)), (TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, (1, 0))] {
        let mut partial = read.clone();
        partial.sources.iter_mut().find(|s| s.source == source).unwrap().complete_scope = false;
        assert_eq!(counts(&partial, true), expected);
    }
}

#[tokio::test]
async fn only_completed_successful_runs_are_positive_history_and_logging_controls_what_can_be_missing() {
    let mut read = captured().await;
    let JobValue::Run(mut run) = read.observations[1].clone().into_parts().1 else { panic!("expected run") };
    assert!(original(&read).work(&read.observations[1]).is_none());
    run.finished_at = Some("2026-11-15T09:10:00.000002Z".into());
    run.succeeded = Some(false);
    let failed = JobRow::new(JobValue::Run(run.clone())).unwrap();
    assert!(original(&read).work(&failed).is_none());
    run.succeeded = Some(true);
    run.sql_state = None;
    let succeeded = JobRow::new(JobValue::Run(run)).unwrap();
    let (job, evidence) = original(&read).work(&succeeded).unwrap();
    assert_eq!(job[0], "1000");
    assert!(matches!(evidence.went_well, Some(GoodRun::Listed(_))));
    for logged in [Some(false), None, Some(true)] {
        read.metadata.successful_runs_logged = logged;
        let (_, definition) = original(&read).work(&read.observations[0]).unwrap();
        assert_eq!(definition.went_well, (logged != Some(true)).then_some(GoodRun::Unlisted));
    }
}

#[tokio::test]
async fn scheduler_reports_distinguish_aggregates_and_limit_only_when_rows_are_hidden() {
    let mut read = captured().await;
    let roster = Roster::new([&PROFILE], &[&crate::ID]).unwrap();
    let show = |snapshot: &JobRead, limit| {
        let scope = ReportScope { limit, roster: &roster, dialect: PROFILE.dialect() };
        present(&ScheduleRead { snapshot, complete: true }, &scope).unwrap()
    };
    let full = show(&read, 2);
    assert_eq!(full.title, JOBS_SECTION.title().display());
    assert_eq!(full.entries.len(), 2);
    let limited = show(&read, 1);
    assert_eq!(limited.entries.len(), 1);
    assert_eq!(limited.limitations.len(), full.limitations.len() + 1);
    add_aggregate(&mut read);
    let with_aggregate = show(&read, 3);
    assert_ne!(with_aggregate.title, full.title);
    assert_eq!(with_aggregate.entries.len(), 3);
}
