use super::{
    CollectionDescription, SourceObservation, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TimescaleJobViewState, source,
    timescale_jobs_from_source,
};
use crate::telemetry::{
    DiagnosticOriginalCondition, EngineIncident, ExportedRecord, ProviderIncident, ProviderIncidentSource,
    TelemetryRecord,
};
use culprit_model::identity::DatabaseIdentity;
use culprit_model::{CaptureIdentity, StateSourceCoverage};
use culprit_postgres_knowledge::diagnostic_incident::PostgresDiagnosticIncident;
use culprit_postgres_knowledge::incident_history::PostgresIncidentFamily;
use culprit_postgres_knowledge::timescale::jobs::evidence::{
    MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS, TimescaleContinuousAggregate, TimescaleMaterialization,
    TimescaleRelationLabel,
};
use culprit_postgres_knowledge::timescale::jobs::evidence::{
    TimescaleMaterializationObjective, incidents::LateMaterialization,
};
fn point() -> TimescaleContinuousAggregate {
    let relation = |schema: &str, name: &str| TimescaleRelationLabel { schema: schema.into(), name: name.into() };
    TimescaleContinuousAggregate {
        position: 1,
        observed_at: "2020-01-02T12:00:00.5Z".into(),
        view: relation("public", "aggregate"),
        source_hypertable: relation("public", "readings"),
        materialization_hypertable: relation("_timescaledb_internal", "_materialized_hypertable_2"),
        owner: "native-owner".into(),
        materialized_only: false,
        compression_enabled: true,
        materialization: None,
        granular_refresh_enabled: None,
    }
}
fn fixture() -> (CollectionDescription, crate::Observation) {
    let point = point();
    let row = crate::Observation::sample(
        TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::TimescaleContinuousAggregate(Box::new(point)),
        )),
    );
    let mut source = source(&[]);
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Postgres(culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobsScope {
                ..
            })),
    } = &mut source.observation
    else {
        panic!()
    };
    snapshot.records = 1;
    snapshot.sources[2] = StateSourceCoverage::collected(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE.into(), 1);
    (source, row)
}
#[test]
fn configuration_retains_native_nulls_and_qualified_labels_with_exact_current_source_coverage() {
    let roster = culprit_portable_roster::builtin_roster();
    let (source, row) = fixture();
    let read = timescale_jobs_from_source(&source, vec![row.clone()]).unwrap();
    assert!(read.is_valid());
    let record = TelemetryRecord::Operational(row);
    let capture = CaptureIdentity { observation_id: "original-aggregate".into(), revision: None };
    let original = ExportedRecord::new_in(
        &source,
        &capture,
        record,
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    assert_eq!(serde_json::from_value::<ExportedRecord>(serde_json::to_value(&original).unwrap()).unwrap(), original);
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::TimescaleContinuousAggregate(point),
    )) = &read.observations[0].body
    else {
        panic!()
    };
    assert!(point.granular_refresh_enabled.is_none());
    assert!(!point.materialized_only);
}
#[test]
fn catalog_points_cannot_borrow_an_unavailable_view_other_engine_or_ordinary_operational_source() {
    let roster = culprit_portable_roster::builtin_roster();
    let (source, row) = fixture();
    for change in ["denied", "time", "engine", "ordinary"] {
        let mut source = source.clone();
        match change {
            "denied" => {
                let SourceObservation::Snapshot {
                    header: None,
                    scope:
                        Some(crate::facts::EngineFact::Postgres(
                            culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobsScope { metadata, .. },
                        )),
                    ..
                } = &mut source.observation
                else {
                    panic!()
                };
                metadata.views[4].state = TimescaleJobViewState::PermissionDenied;
            }
            "time" => {
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope:
                        Some(crate::facts::EngineFact::Postgres(
                            culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobsScope { .. },
                        )),
                } = &mut source.observation
                else {
                    panic!()
                };
                snapshot.observed_until = snapshot.observed_from.clone();
            }
            "engine" => {
                source.target = DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::MSSQL,
                    "owned-db",
                    "owned.invalid",
                    1433,
                    None,
                )
                .into()
            }
            "ordinary" => {
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope:
                        Some(crate::facts::EngineFact::Postgres(
                            culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobsScope { .. },
                        )),
                } = source.observation.clone()
                else {
                    panic!()
                };
                source.observation = SourceObservation::plain_snapshot(snapshot);
            }
            _ => unreachable!(),
        }
        assert!(timescale_jobs_from_source(&source, vec![row.clone()]).is_err(), "{change}");
        assert!(
            ExportedRecord::new_in(
                &source,
                &CaptureIdentity { observation_id: "original-aggregate".into(), revision: None },
                TelemetryRecord::Operational(row.clone()),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err(),
            "{change}"
        );
    }
}
#[test]
fn invalid_native_position_or_coverage_is_rejected_without_an_invented_empty_catalog() {
    for position in [0, MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS + 1] {
        let mut point = point();
        point.position = position;
        assert!(!point.is_valid());
        assert!(point.key().is_err());
    }
    let (mut source, row) = fixture();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Postgres(culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobsScope {
                ..
            })),
    } = &mut source.observation
    else {
        panic!()
    };
    snapshot.records = MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS + 1;
    snapshot.sources[2] =
        StateSourceCoverage::collected(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE.into(), snapshot.records);
    assert!(timescale_jobs_from_source(&source, vec![row]).is_err());
}

#[test]
fn a_deadline_uses_the_source_clock_and_the_exact_materialization_and_objective() {
    let (source, mut row) = fixture();
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(crate::facts::EngineFact::Postgres(culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobsScope {
                metadata,
                ..
            })),
        ..
    } = &source.observation
    else {
        panic!()
    };
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::TimescaleContinuousAggregate(aggregate),
    )) = &mut row.body
    else {
        panic!()
    };
    aggregate.materialized_only = true;
    let objective = TimescaleMaterializationObjective {
        max_lag_minutes: 60,
        materialization_id: 7,
        server_started_at: "2020-01-01T00:00:00Z".into(),
        extension: metadata.extension.as_ref().unwrap().key().unwrap(),
    };
    aggregate.materialization = Some(TimescaleMaterialization {
        boundary: "2020-01-02T11:00:00.499999Z".into(),
        objective: Some(objective.clone()),
        pending: None,
    });
    let subject = aggregate.key().unwrap();
    assert_eq!(aggregate.behind_objective(), Some(true));
    aggregate.position = 2;
    aggregate.materialization.as_mut().unwrap().boundary = "2020-01-02T11:00:00.500000Z".into();
    assert_eq!(aggregate.behind_objective(), Some(false));
    assert_eq!(aggregate.key().unwrap(), subject);
    for replacement in [
        TimescaleMaterializationObjective { max_lag_minutes: 120, ..objective.clone() },
        TimescaleMaterializationObjective { materialization_id: 8, ..objective.clone() },
        TimescaleMaterializationObjective { server_started_at: "2020-01-02T09:00:00Z".into(), ..objective.clone() },
    ] {
        aggregate.materialization.as_mut().unwrap().objective = Some(replacement);
        assert_ne!(aggregate.key().unwrap(), subject);
    }
    aggregate.materialization.as_mut().unwrap().objective = Some(objective);
    aggregate.materialized_only = false;
    assert!(aggregate.behind_objective().is_none() && !aggregate.is_valid());
    aggregate.materialized_only = true;
    row.key = subject;
    let healthy = TelemetryRecord::Operational(row.clone());
    assert!(
        ProviderIncidentSource::Postgres(PostgresIncidentFamily::TimescaleJobs).observes_healthy(&source, &healthy)
    );
    assert!(DiagnosticOriginalCondition::from_record(&source, &healthy).is_none());
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::TimescaleContinuousAggregate(aggregate),
    )) = &mut row.body
    else {
        panic!()
    };
    aggregate.materialization.as_mut().unwrap().boundary = "2020-01-02T11:00:00.499999Z".into();
    let late = TelemetryRecord::Operational(row.clone());
    let replay: TelemetryRecord = serde_json::from_slice(&serde_json::to_vec(&late).unwrap()).unwrap();
    for record in [&late, &replay] {
        let Some(DiagnosticOriginalCondition::Provider { incident }) =
            DiagnosticOriginalCondition::from_record(&source, record)
        else {
            panic!("missing qualified materialization incident");
        };
        assert!(matches!(
            incident,
            ProviderIncident::Engine(EngineIncident::Postgres(
                PostgresDiagnosticIncident::TimescaleMaterializationLate(LateMaterialization {
                    max_lag_minutes: 60,
                    ..
                })
            ))
        ));
        assert!(incident.original_detail(&source, record).is_some());
        assert!(
            !ProviderIncidentSource::Postgres(PostgresIncidentFamily::TimescaleJobs).observes_healthy(&source, record)
        );
    }
    let mut foreign = source.clone();
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(crate::facts::EngineFact::Postgres(culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobsScope {
                metadata,
                ..
            })),
        ..
    } = &mut foreign.observation
    else {
        panic!()
    };
    metadata.extension.as_mut().unwrap().qualifiers.insert("version".into(), "2.32.0".into());
    assert!(DiagnosticOriginalCondition::from_record(&foreign, &replay).is_none());
    assert!(
        !ProviderIncidentSource::Postgres(PostgresIncidentFamily::TimescaleJobs).observes_healthy(&foreign, &replay)
    );
}
