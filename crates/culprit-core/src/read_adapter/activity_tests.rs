//! Native frame projections must preserve the admission evidence, including empty partial reads.
use super::{bind_mysql_frozen, bind_postgres_activity};
use crate::telemetry::{CollectionRequest, CollectionSelection};
use culprit_model::{DatabaseIdentity, EngineId, MeasurementScope, StateSourceCoverage};
use culprit_mysql_knowledge::frozen_capture::FrozenCapture;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, CollectionSubject, NativeReadContext, SourcePartition,
    activity::ActivityFrame,
};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: Default::default(),
    }
}

fn partial<Row>(engine: EngineId, source: &str, population: ActivityPopulation) -> ActivityFrame<Row> {
    let context = NativeReadContext {
        target: DatabaseIdentity::server(engine, "db", "fixture.invalid", 15432, None).into(),
        partition: SourcePartition::Target,
        observed_from: "2026-03-04T12:00:00Z".into(),
        observed_until: "2026-03-04T12:01:00Z".into(),
        database_writable: Some(true),
    };
    let snapshot = ActivitySnapshotDescription {
        epoch: Some("session-epoch".into()),
        database_writable: context.database_writable,
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        at: "2026-03-04T12:00:10Z".into(),
        scope: MeasurementScope::Database,
        population,
        native_rows: 1,
        counted: Default::default(),
        observations: 0,
        coverage: StateSourceCoverage::observed(source.into(), 0, false),
    };
    assert!(snapshot.is_valid());
    ActivityFrame { context, snapshot, rows: Vec::new() }
}

#[test]
fn the_activity_projection_cannot_replace_the_held_reader_clock_or_role() {
    let frame = || partial(engine_ids::POSTGRES, "pg_stat_activity", ActivityPopulation::ClientBackends);
    let valid = frame();
    let expected = valid.context.clone();
    let frozen = bind_postgres_activity(valid, &request()).unwrap();
    assert!(frozen.records.is_empty());
    assert_eq!(frozen.description.activity_read_context().unwrap(), expected);
    let mut unrelated = frame();
    unrelated.snapshot.coverage.source = "unrelated-activity".into();
    assert!(bind_postgres_activity(unrelated, &request()).is_err());
    let foreign = partial(engine_ids::MYSQL, "pg_stat_activity", ActivityPopulation::ClientBackends);
    assert!(bind_postgres_activity(foreign, &request()).is_err());

    let mut changed = frame();
    changed.snapshot.database_writable = Some(false);
    assert!(bind_postgres_activity(changed, &request()).is_err());
    let mut changed = frame();
    changed.context.observed_until = "2026-03-04T12:02:00Z".into();
    assert!(bind_postgres_activity(changed, &request()).is_err());
}

#[test]
fn a_filtered_activity_row_cannot_be_counted_as_an_observed_participant() {
    let source = culprit_mysql_knowledge::activity::SOURCE;
    let frame = || partial(engine_ids::MYSQL, source, ActivityPopulation::DefaultDatabaseConnections);
    let bind = |frame| bind_mysql_frozen(FrozenCapture::Activity(Box::new(frame)), &request());
    assert!(bind(frame()).unwrap().records.is_empty());
    let mut changed = frame();
    changed.snapshot.observations = 1;
    changed.snapshot.coverage = StateSourceCoverage::observed(source.into(), 1, false);
    assert!(changed.snapshot.is_valid());
    assert!(bind(changed).is_err());
}
