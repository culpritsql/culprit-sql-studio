use super::*;
use crate::timescale::jobs::{
    acquisition::JobValue,
    evidence::{
        TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOBS_SOURCE, TimescaleMaterialization,
        TimescaleMaterializationObjective, incidents::LateMaterialization,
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
        PostgresDiagnosticIncident::TimescaleMaterializationLate(LateMaterialization { view: label, max_lag_minutes })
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
