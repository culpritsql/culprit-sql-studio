use super::*;
use crate::timescale::jobs::{
    acquisition::JobValue,
    evidence::{
        TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOBS_SOURCE, TimescaleJobProcedure, TimescaleMaterialization,
        TimescaleMaterializationObjective, TimescaleRelationLabel, incidents::LateMaterialization,
    },
    test_support::{add_aggregate, captured},
};

async fn monitored_view() -> (Source, Facts, Box<TimescaleContinuousAggregate>) {
    let mut jobs = captured().await;
    add_aggregate(&mut jobs);
    let records = jobs.observations.len() as u32;
    let JobValue::Aggregate(mut view) = jobs.observations.pop().unwrap().into_parts().1 else {
        panic!("expected a continuous aggregate")
    };
    view.materialized_only = true;
    view.materialization = Some(TimescaleMaterialization {
        objective: Some(TimescaleMaterializationObjective {
            max_lag_minutes: 10,
            materialization_id: 42,
            server_started_at: "2026-11-14T00:00:00Z".into(),
            extension: jobs.metadata.extension.as_ref().unwrap().key().unwrap(),
        }),
        boundary: "2026-11-15T09:00:00Z".into(),
        pending: None,
    });
    let scope = Facts::TimescaleJobsScope { metadata: Box::new(jobs.metadata) };
    let source = Source {
        target: jobs.context.target,
        partition: jobs.context.partition,
        source: TIMESCALE_JOBS_SOURCE.into(),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Jobs,
            observed_from: jobs.context.observed_from,
            observed_until: jobs.context.observed_until,
            records,
            sources: jobs.sources,
        },
        continuity: SourceContinuity::Unverified,
        bare: false,
    };
    (source, scope, view)
}

fn aggregate(view: &TimescaleContinuousAggregate) -> Record<'_> {
    assert!(view.is_valid());
    Record {
        header: SavedRow {
            source: ObservedSourceId::new(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE),
            key: view.key().unwrap(),
            scope: MeasurementScope::Database,
            identity: None,
        },
        point: Point::Aggregate(view),
    }
}

#[tokio::test]
async fn recorded_job_metadata_must_match_the_capture_before_it_can_explain_incidents() {
    let (mut source, scope, _) = monitored_view().await;
    let families = |source: &Source| {
        <Facts as OwnIncidents<Source, Record>>::families(&IncidentRead {
            source,
            dataset: DatasetFields::Jobs,
            recorded: Recorded::Scope(&scope),
        })
    };
    assert_eq!(families(&source), &[Family::TimescaleJobs]);
    source.source = ARCHIVER_SOURCE.into();
    assert!(families(&source).is_empty());
}

#[tokio::test]
async fn late_materialization_needs_the_same_view_and_objective_and_stops_at_the_deadline() {
    let (source, scope, mut view) = monitored_view().await;
    let read = IncidentRead { source: &source, dataset: DatasetFields::Jobs, recorded: Recorded::Scope(&scope) };
    let late = aggregate(&view);
    let incident = |name: &str, max_lag_minutes| {
        let mut label = view.view.clone();
        label.name = name.to_owned();
        PostgresDiagnosticIncident::TimescaleMaterializationLate(LateMaterialization {
            view: label,
            max_lag_minutes,
            job: None,
        })
    };
    let expected = incident("daily", 10);
    assert_eq!(Facts::incident(Family::TimescaleJobs, &read, &late.row()).as_ref(), Some(&expected));
    assert!(Facts::detail(&expected, &read, &late.row()).is_some());
    for unrelated in [incident("hourly", 10), incident("daily", 5)] {
        assert!(Facts::detail(&unrelated, &read, &late.row()).is_none());
    }
    assert!(!Facts::is_over(Family::TimescaleJobs, &read, &late.row()));

    view.materialization.as_mut().unwrap().boundary = "2026-11-15T09:50:00.000003Z".into();
    let on_time = aggregate(&view);
    assert!(Facts::detail(&expected, &read, &on_time.row()).is_none());
    assert!(Facts::incident(Family::TimescaleJobs, &read, &on_time.row()).is_none());
    assert!(Facts::is_over(Family::TimescaleJobs, &read, &on_time.row()));
}

fn job(state: &TimescaleJobState) -> Record<'_> {
    assert!(state.is_valid());
    Record {
        header: SavedRow {
            source: ObservedSourceId::new(TIMESCALE_JOBS_SOURCE),
            key: state.key().unwrap(),
            scope: MeasurementScope::Database,
            identity: None,
        },
        point: Point::Job(state),
    }
}

/// A job as the list has it, with another number, another procedure and another table.
async fn listed_job(number: &str, procedure: &str, on: &TimescaleRelationLabel) -> TimescaleJobState {
    let mut states = captured().await.observations.into_iter().filter_map(|row| match row.into_parts().1 {
        JobValue::State(state) => Some(*state),
        _ => None,
    });
    let label = |schema: &str, name: &str| TimescaleJobProcedure { schema: schema.into(), name: name.into() };
    TimescaleJobState {
        position: number.parse().unwrap(),
        job_id: number.into(),
        procedure: label("_timescaledb_functions", procedure),
        hypertable: Some(label(&on.schema, &on.name)),
        ..states.next_back().unwrap()
    }
}

#[tokio::test]
async fn a_late_view_names_its_refresh_job_only_if_the_whole_list_has_just_that_one() {
    const REFRESH: &str = "policy_refresh_continuous_aggregate";
    let (mut source, scope, view) = monitored_view().await;
    let another = TimescaleRelationLabel { schema: "app".into(), name: "hourly".into() };
    let jobs = [
        listed_job("1", REFRESH, &view.view).await,
        listed_job("2", REFRESH, &another).await,
        listed_job("3", "policy_retention", &view.view).await,
        // The list of an older version has the table that holds the rows of the view.
        listed_job("4", REFRESH, &view.materialization_hypertable).await,
    ];
    let named = |source: &Source, listed: &[usize]| {
        let late = aggregate(&view);
        let jobs: Vec<_> = listed.iter().map(|&place| job(&jobs[place])).collect();
        let rows: Vec<_> = std::iter::once(&late).chain(&jobs).map(|row| Some(RowView { own: None, row })).collect();
        let read = IncidentRead { source, dataset: DatasetFields::Jobs, recorded: Recorded::Scope(&scope) };
        let incidents = Facts::incidents_of_all(Family::TimescaleJobs, &read, &rows).unwrap();
        let [(0, PostgresDiagnosticIncident::TimescaleMaterializationLate(late))] = incidents.as_slice() else {
            panic!("only the view is late: {incidents:?}")
        };
        late.job.as_ref().map(|job| job.number.clone())
    };
    assert_eq!(named(&source, &[0, 1, 2]).as_deref(), Some("1"));
    assert_eq!(named(&source, &[1, 2, 3]).as_deref(), Some("4"));
    assert_eq!(named(&source, &[1, 2]), None, "no job refreshes it");
    assert_eq!(named(&source, &[0, 3]), None, "nothing says which of two is late");

    let list = source.snapshot.sources.iter_mut().find(|read| read.source == TIMESCALE_JOBS_SOURCE).unwrap();
    *list = StateSourceCoverage::observed(TIMESCALE_JOBS_SOURCE.into(), list.records, false);
    assert_eq!(named(&source, &[0, 1, 2]), None, "another job can be missing from the list");
}
