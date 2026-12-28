use super::{
    CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TaskSpaceObservation,
    TelemetryRecord,
};
use crate::capture_fixtures::{activity_sample, assert_operational_capture, fixture};
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql::request_work::task_space::{TaskRequestCheck, TaskRequestState};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::task_space::TaskSpaceIdentity;

/// One native task point per execution context. Counter sizes, SQL and later check outcomes never form identity.
pub fn task_space_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let (manifest, _) = fixture();
    let first = observation("0");
    let second = observation("1");
    let full = vec![record(first), record(second)];
    let mut partial = full.clone();
    for (execution, state) in [("2", TaskRequestState::Changed), ("3", TaskRequestState::Missing)] {
        let mut row = observation(execution);
        row.after_check.as_mut().unwrap().state = state;
        row.request.as_mut().unwrap().statement =
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        row.statement_identity = None;
        row.plan_identity = None;
        partial.push(record(row));
    }
    let mut unassigned = unassigned_observation("4");
    unassigned.user_allocated_pages = None;
    unassigned.internal_deallocated_pages = None;
    partial.push(record(unassigned));
    let mut quiet_checked = observation("0");
    quiet_checked.user_allocated_pages = Some(Counter::new(0));
    quiet_checked.user_deallocated_pages = Some(Counter::new(0));
    quiet_checked.internal_allocated_pages = Some(Counter::new(0));
    quiet_checked.internal_deallocated_pages = Some(Counter::new(0));
    let mut ordinary_unassigned = unassigned_observation("5");
    ordinary_unassigned.user_allocated_pages = Some(Counter::new(64));
    ordinary_unassigned.user_deallocated_pages = Some(Counter::new(0));
    ordinary_unassigned.internal_allocated_pages = Some(Counter::new(0));
    ordinary_unassigned.internal_deallocated_pages = Some(Counter::new(0));
    [
        (full, culprit_model::SourceState::Collected),
        (partial, culprit_model::SourceState::Partial),
        (vec![], culprit_model::SourceState::Empty),
        (vec![], culprit_model::SourceState::Unavailable),
        (vec![record(quiet_checked), record(ordinary_unassigned)], culprit_model::SourceState::Partial),
    ]
    .into_iter()
    .map(|(records, state)| {
        let mut source = manifest.source.clone();
        source.source = "native-task-capture".into();
        source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)),
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: records.len() as u32,
            sources: vec![if state == culprit_model::SourceState::Unavailable {
                StateSourceCoverage::unavailable(
                    culprit_mssql::read_sources::activity::TASK_SPACE.id.into(),
                    culprit_model::ErrorCode::PermissionDenied,
                    None,
                )
            } else {
                StateSourceCoverage::observed(
                    culprit_mssql::read_sources::activity::TASK_SPACE.id.into(),
                    records.len() as u32,
                    state != culprit_model::SourceState::Partial,
                )
            }],
        });
        (source, records)
    })
    .collect()
}

fn unassigned_observation(execution: &str) -> TaskSpaceObservation {
    let mut row = observation(execution);
    row.request = None;
    row.before_check = None;
    row.after_check = None;
    row.statement_identity = None;
    row.plan_identity = None;
    row
}

fn observation(execution: &str) -> TaskSpaceObservation {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut request = activity_sample();
    request.statement = DefinitionPayload::sql_with_grammar(
        "SELECT note FROM dbo.orders WHERE id=9264",
        roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
    );
    request.statement_identity = Some(NativeIdentity::new("native-task-sql-handle"));
    TaskSpaceObservation {
        source: culprit_mssql::read_sources::activity::TASK_SPACE.id.into(),
        observed_at: "2020-01-01T12:00:00.250000000Z".into(),
        task: TaskSpaceIdentity {
            session_id: request.key.session.id.clone(),
            request_id: request.key.request.as_ref().unwrap().id.clone(),
            execution_context_id: execution.into(),
        },
        native_database_id: "2".into(),
        bytes_per_page: 8192,
        user_allocated_pages: Some(Counter::new(9_223_372_036_854_775_807)),
        user_deallocated_pages: Some(Counter::new(0)),
        internal_allocated_pages: None,
        internal_deallocated_pages: Some(Counter::new(9_007_199_254_740_993)),
        request: Some(request),
        before_check: Some(TaskRequestCheck {
            observed_at: "2020-01-01T12:00:00.300000000Z".into(),
            state: TaskRequestState::SameStatement,
        }),
        after_check: Some(TaskRequestCheck {
            observed_at: "2020-01-01T12:00:00.700000000Z".into(),
            state: TaskRequestState::SameStatement,
        }),
        statement_identity: Some(NativeIdentity::new("native-task-sql-handle")),
        plan_identity: Some(NativeIdentity::new("native-task-plan-handle")),
    }
}

fn record(row: TaskSpaceObservation) -> TelemetryRecord {
    assert!(row.is_valid());
    TelemetryRecord::Operational(culprit_core::Observation::sample(
        row.source.clone(),
        row.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::TaskSpace(Box::new(row)),
        )),
    ))
}

pub fn assert_task_space_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    assert_operational_capture(capture, source, records);
    assert!(source.target.database().is_some());
    assert_eq!(
        source.observation.snapshot().unwrap().dataset,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace))
    );
}
