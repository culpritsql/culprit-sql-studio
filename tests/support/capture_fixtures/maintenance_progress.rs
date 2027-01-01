//! Controlled native maintenance points exercise archive semantics, never production work authority.
use super::{
    ActivityRequestFocus, CollectionDescription, CollectionRequest, CollectionSelection, ExportedRecord,
    FocusedRequestResult, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord,
};
use crate::capture_fixtures::{activity::activity_observation, fixture};
use culprit_model::Counter;
use culprit_model::{
    ActivityScopeBasis,
    coverage::StateSourceCoverage,
    identity::{
        FocusedRequestBinding, FocusedRequestMembership, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    },
    plan::{DefinitionPayload, digest},
    time::SourceContinuity,
};
use culprit_model::{EngineId, MeasurementScope};
use culprit_postgres_knowledge::{
    family::maintenance_command::MaintenanceCommand,
    maintenance_progress::{
        PostgresIndexBuildProgress, PostgresMaintenanceProgressObservation, PostgresMaintenanceWork,
    },
};
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, CollectionBudget, CollectionSubject, DiagnosticEvidenceRef,
    SourcePartition,
};
use culprit_yugabyte_knowledge::maintenance_progress::{YsqlIndexBuildProgress, YsqlMaintenanceProgressObservation};
mod non_index;

pub fn maintenance_progress_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let mut cases = [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE]
        .into_iter()
        .flat_map(|engine| {
            [
                (FocusedRequestBinding::Matched, FocusedRequestMembership::Observed),
                (FocusedRequestBinding::UnverifiedOriginalScope, FocusedRequestMembership::Observed),
                (FocusedRequestBinding::ParticipantMissing, FocusedRequestMembership::NotObserved),
                (FocusedRequestBinding::Matched, FocusedRequestMembership::Unavailable),
            ]
            .into_iter()
            .map(move |(binding, membership)| evidence(engine.clone(), binding, membership))
        })
        .collect::<Vec<_>>();
    cases.extend(non_index::evidence_cases());
    cases
}

fn evidence(
    engine: EngineId,
    binding: FocusedRequestBinding,
    membership: FocusedRequestMembership,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let original = original_source(engine.clone());
    let mut focus = original_focus(&original);
    if binding == FocusedRequestBinding::UnverifiedOriginalScope {
        // The original Activity reader did not establish a compute member. This read cannot supply it retroactively.
        let mut unqualified = original.clone();
        unqualified.partition = SourcePartition::Target;
        focus = original_focus(&unqualified);
    }
    let at = "2020-01-01T12:00:01Z";
    let mut records = Vec::new();
    if membership == FocusedRequestMembership::Observed {
        let obs = match engine.as_str() {
            "postgres" => {
                let point = PostgresMaintenanceProgressObservation {
                    observed_at: at.into(),
                    actor: focus.original.key.clone(),
                    statement: focus.statement_identity.clone(),
                    database_oid: "16384".into(),
                    relation_oid: "16420".into(),
                    index_oid: Some("0".into()),
                    command: MaintenanceCommand::CreateIndexConcurrently,
                    phase: "building index: scanning table".into(),
                    work: PostgresMaintenanceWork::IndexBuild {
                        progress: Box::new(PostgresIndexBuildProgress {
                            blocks_total: Some(Counter::new(9_007_199_254_740_993)),
                            blocks_done: Some(Counter::new(0)),
                            current_locker_pid: Some("0".into()),
                            ..Default::default()
                        }),
                    },
                };
                culprit_core::Observation::engine_sample(
                    "pg_stat_progress_create_index",
                    point.key().unwrap(),
                    culprit_postgres_knowledge::facts::PostgresFact::MaintenanceProgress(Box::new(point)).into(),
                )
            }
            "yugabyte" => {
                let point = YsqlMaintenanceProgressObservation {
                    observed_at: at.into(),
                    actor: focus.original.key.clone(),
                    statement: focus.statement_identity.clone(),
                    database_oid: "16384".into(),
                    relation_oid: "16420".into(),
                    index_oid: Some("0".into()),
                    command: MaintenanceCommand::CreateIndexConcurrently,
                    phase: "backfilling".into(),
                    progress: Box::new(YsqlIndexBuildProgress {
                        tuples_done: Some(Counter::new(9_007_199_254_740_993)),
                        tuples_total_estimate: Some(Counter::new(42)),
                    }),
                };
                culprit_core::Observation::engine_sample(
                    "pg_stat_progress_create_index",
                    point.key().unwrap(),
                    culprit_yugabyte_knowledge::evidence::YugabyteFact::MaintenanceProgress(Box::new(point)).into(),
                )
            }
            _ => unreachable!("fixture engines are explicit"),
        };
        records.push(TelemetryRecord::Operational(obs));
    }
    let coverage = if membership == FocusedRequestMembership::Unavailable {
        StateSourceCoverage::unavailable(
            "pg_stat_progress_create_index".into(),
            culprit_model::ErrorCode::PermissionDenied,
            None,
        )
    } else {
        StateSourceCoverage::observed("pg_stat_progress_create_index".into(), records.len() as u32, true)
    };
    let source = CollectionDescription {
        target: original.target,
        partition: original.partition,
        source: "pg_stat_progress_create_index".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::focused_request(
            StateSnapshotDescription {
                dataset: SnapshotDataset::MaintenanceProgress,
                observed_from: at.into(),
                observed_until: at.into(),
                records: records.len() as u32,
                sources: vec![coverage],
            },
            Box::new(FocusedRequestResult {
                focus: Some(Box::new(focus.clone())),
                database_writable: role(engine),
                binding,
                membership,
            }),
        ),
    };
    assert!(
        source
            .matches_request(&CollectionRequest {
                subject: CollectionSubject::Database,
                selection: CollectionSelection::focused_request_snapshot(
                    SnapshotDataset::MaintenanceProgress,
                    Box::new(focus)
                ),
                budget: CollectionBudget::default(),
            })
            .is_ok()
    );
    (source, records)
}

fn original_source(engine: EngineId) -> CollectionDescription {
    CollectionDescription {
        target: culprit_model::DatabaseIdentity::server(engine.clone(), "db", "fixture.invalid", 5432, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: engine.clone(),
                kind: if engine == culprit_portable_roster::engine_ids::POSTGRES {
                    SharedResourceKind::Instance
                } else {
                    SharedResourceKind::Node
                },
                namespace: NativeIdentity::new("private-maintenance-namespace"),
                native: NativeIdentity::new("private-maintenance-member"),
            }),
            epoch: Some("private-maintenance-process-epoch".into()),
        },
        source: "pg_stat_activity".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            epoch: Some("private-maintenance-process-epoch".into()),
            database_writable: role(engine),
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:00Z".into(),
            at: "2020-01-01T12:00:00Z".into(),
            scope: MeasurementScope::Database,
            population: ActivityPopulation::ClientBackends,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::collected("pg_stat_activity".into(), 1),
        }),
    }
}

fn original_focus(source: &CollectionDescription) -> ActivityRequestFocus {
    let roster = culprit_portable_roster::builtin_roster();
    let grammar = roster.require(&source.target.engine()).unwrap().grammar();
    let sql = "CREATE INDEX CONCURRENTLY private_maintenance_index ON private_maintenance_table (id)";
    let mut actor = activity_observation(DefinitionPayload::sql_with_grammar(sql, grammar));
    actor.statement_maintenance = Some(culprit_model::StatementMaintenance::classify_for_grammar(sql, grammar));
    actor.scope = ActivityScopeBasis::SessionDatabase;
    actor.command = None;
    actor.state = "active".into();
    actor.wait = None;
    actor.key.session.generation = "2020-01-01T11:55:00.000000Z".into();
    actor.key.request.as_mut().unwrap().id = "statement".into();
    actor.statement_identity = Some(NativeIdentity::new("private-maintenance-native-statement"));
    let capture = fixture().0.capture;
    let row = ExportedRecord::new_in(
        source,
        &capture,
        TelemetryRecord::from(actor),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let parent =
        DiagnosticEvidenceRef::from_export(source, &digest(b"original maintenance manifest"), &row, 0).unwrap();
    let TelemetryRecord::Activity(actor) = row.record else { unreachable!() };
    ActivityRequestFocus {
        parent,
        target: source.target.clone(),
        partition: source.partition.clone(),
        database_writable: role(source.target.engine()),
        source: source.source.clone(),
        epoch: Some("private-maintenance-process-epoch".into()),
        original_observed_at: "2020-01-01T12:00:00Z".into(),
        statement_identity: actor.statement_identity.clone(),
        original: *actor,
    }
}

fn role(engine: EngineId) -> Option<bool> {
    match engine.as_str() {
        "postgres" => Some(true),
        "yugabyte" => None,
        _ => unreachable!("fixture engines are explicit"),
    }
}
