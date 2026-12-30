//! Scheduler captures shared by the report and incident owners.

use super::{
    acquisition::{JobRead, JobRow, JobValue},
    evidence::{
        TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TimescaleContinuousAggregate, TimescaleJobViewKind,
        TimescaleJobViewState, TimescaleRelationLabel,
    },
};
use crate::{fixtures::job_rows, reads::native::jobs::capture_with_objectives};
use culprit_model::StateSourceCoverage;
use culprit_protocol::CollectionBudget;

pub(crate) async fn captured() -> JobRead {
    capture_with_objectives(
        &mut job_rows::reader(),
        "fixture.invalid",
        9,
        &CollectionBudget::default(),
        &Default::default(),
        None,
        None,
    )
    .await
    .unwrap()
}

pub(crate) fn add_aggregate(read: &mut JobRead) {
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
