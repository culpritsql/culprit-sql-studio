use super::MssqlWorkerStarvationPoint;
use crate::telemetry::{
    ActivityObservation, CollectionDescription, ExportedRecord, SnapshotCaptureHeader, SourceObservation,
    SourceReadExecutionScope, SourceReadQuestion, StateSnapshotDescription, TelemetryRecord,
};
use crate::telemetry::{NativeDataset, SnapshotDataset};
use culprit_check_kit::own_incidents::{IncidentRead, OwnIncidents, Recorded};
use culprit_model::Counter;
use culprit_model::plan::digest;
use culprit_model::{CaptureIdentity, SourceContinuity, StateSourceCoverage};
use culprit_mssql::operations::queues::{QueueKind, QueueSample};
use culprit_mssql::source_read::SharedResourceReadScope;
use culprit_mssql::test_support::workers::point;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::CollectionSubject;
use culprit_protocol::SourceReadHeader;
use culprit_protocol::own_rows::RowView;
use culprit_protocol::source_read::SharedReadAuthority;
use culprit_protocol::{CollectionTarget, DatasetFields, NativeReadContext, SourcePartition};
#[test]
fn local_readonly_and_shared_resource_scopes_are_distinct_and_shared_role_is_not_fabricated() {
    let mut context = point::<ActivityObservation>().context;
    context.database_writable = Some(false);
    let local =
        SourceReadExecutionScope::from_context(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation), &context)
            .unwrap();
    assert_eq!(local.database_writable(), Some(false));
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &context.partition else { panic!() };
    context.target = CollectionTarget::Shared(member.clone());
    context.database_writable = None;
    let shared =
        SourceReadExecutionScope::from_context(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation), &context)
            .unwrap();
    assert_eq!(shared.database_writable(), None);
    assert!(matches!(shared.subject(), CollectionSubject::Shared { .. }));
    assert!(!shared.accepts_question(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors)));
    assert!(
        SourceReadExecutionScope::from_context(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory), &context)
            .is_err()
    );
    context.database_writable = Some(false);
    assert!(SharedResourceReadScope::from_context(&context).is_err());
}
fn worker_queue() -> crate::Observation {
    crate::Observation::engine_sample(
        culprit_mssql::read_sources::activity::WORKER_QUEUE.id,
        "worker-tasks",
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::Queue(QueueSample {
            kind: QueueKind::WorkerTasks,
            count: Counter::new(1),
            scope: culprit_model::MeasurementScope::Database,
            unattributed_count: Counter::new(0),
            unattributed_longest_wait_ms: None,
            longest_wait_ms: Some(Counter::new(100)),
            minimum_wait_ms: 100,
        })),
    )
}

fn operational_capture(owner: &NativeReadContext, dataset: SnapshotDataset, label: &str) -> CollectionDescription {
    CollectionDescription {
        target: owner.target.clone(),
        partition: SourcePartition::Target,
        source: label.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: owner.observed_from.clone(),
            observed_until: owner.observed_until.clone(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(label.into(), 1)],
        }),
    }
}

#[test]
fn a_worker_queue_cannot_be_exported_as_grants_or_as_the_answer_to_an_unasked_question() {
    use culprit_protocol::captured_snapshot::CapturedPopulation;

    let owner = point::<ActivityObservation>().context;
    let roster = culprit_portable_roster::builtin_roster();
    let engine = crate::test_support::engine(&roster, &owner.target.engine());
    let capture = CaptureIdentity { observation_id: "worker-queue".into(), revision: None };
    for (dataset, label, key, expected) in [
        (SnapshotDataset::Operational, culprit_mssql::read_sources::activity::WORKER_QUEUE.id, "worker-tasks", true),
        (SnapshotDataset::Operational, culprit_mssql::read_sources::activity::PENDING_GRANTS.id, "worker-tasks", false),
        (SnapshotDataset::Operational, culprit_mssql::read_sources::activity::WORKER_QUEUE.id, "memory-grants", false),
        (
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WorkerStarvation)),
            culprit_mssql::read_sources::activity::WORKER_QUEUE.id,
            "worker-tasks",
            false,
        ),
    ] {
        let source = operational_capture(&owner, dataset, label);
        let mut row = worker_queue();
        row.source = label.into();
        row.key = key.into();
        let record = TelemetryRecord::Operational(row.clone());
        assert_eq!(source.validate_population([&row], true).is_ok(), expected, "{dataset:?} {label} {key}");
        assert_eq!(record.validate_retained_native_row(&source).is_ok(), expected, "{dataset:?} {label} {key}");
        assert_eq!(
            ExportedRecord::new_in(&source, &capture, record, engine).is_ok(),
            expected,
            "{dataset:?} {label} {key}"
        );
    }
}

/// How many tasks wait, as an incident asks it. No answer isn't the same as nobody: only a queue that somebody measured and
/// found empty ends an incident.
fn waiting_for_a_worker(row: &crate::Observation) -> Option<u64> {
    let owner = point::<ActivityObservation>().context;
    let source = operational_capture(&owner, SnapshotDataset::Operational, row.source.as_str());
    let read = IncidentRead { source: &source, dataset: DatasetFields::Operational, recorded: Recorded::Nothing };
    let own: Option<&crate::facts::MssqlFact> =
        row.body.engine_fact().and_then(culprit_protocol::own_rows::Lends::lend);
    OwnIncidents::extent(&read, &RowView { own, row })?.count
}

#[test]
fn positive_worker_queue_is_not_a_task_count_foreign_source_or_absence_claim() {
    let row = worker_queue();
    assert_eq!(waiting_for_a_worker(&row), Some(1));
    let mut wrong = row.clone();
    wrong.source = culprit_mssql::read_sources::activity::PENDING_GRANTS.id.into();
    assert_eq!(waiting_for_a_worker(&wrong), None);
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::Queue(queue))) =
        &mut wrong.body
    else {
        panic!()
    };
    queue.kind = QueueKind::MemoryGrants;
    assert_eq!(waiting_for_a_worker(&wrong), None);
    let mut zero = row;
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::Queue(queue))) =
        &mut zero.body
    else {
        panic!()
    };
    queue.count = Counter::new(0);
    queue.longest_wait_ms = None;
    assert_eq!(waiting_for_a_worker(&zero), Some(0));
}

#[test]
fn source_binding_requires_this_question_dataset_clock_and_native_member_without_snapshot_fallback() {
    let roster = culprit_portable_roster::builtin_roster();
    let point: MssqlWorkerStarvationPoint = point();
    let source = CollectionDescription {
        target: point.context.target.clone(),
        partition: SourcePartition::Target,
        source: culprit_mssql::read_sources::activity::WORKER_QUEUE.id.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WorkerStarvation)),
                observed_from: point.context.observed_from.clone(),
                observed_until: point.context.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(
                    culprit_mssql::read_sources::activity::WORKER_QUEUE.id.into(),
                    1,
                )],
            },
            SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation),
            digest(b"controlled-worker-focus"),
            Box::new(point.context.clone()),
        ),
    };
    let record = TelemetryRecord::Operational(crate::Observation::sample(
        source.source.clone(),
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlWorkerStarvation(Box::new(point.clone())),
        )),
    ));
    let capture = CaptureIdentity { observation_id: "controlled-worker-point".into(), revision: None };
    let admits = |source: &CollectionDescription| {
        let engine = crate::test_support::engine(&roster, &source.target.engine());
        ExportedRecord::new_in(source, &capture, record.clone(), engine).is_ok()
    };
    assert!(admits(&source));
    // The local queue's shared member is valid in its own right. It cannot replace this database read's target.
    let mut wrong = source.clone();
    wrong.target = CollectionTarget::Shared(point.worker_scope.clone());
    assert!(wrong.target.is_valid());
    assert!(!admits(&wrong));
    let mut wrong = source.clone();
    wrong.partition = point.context.partition.clone();
    assert!(!admits(&wrong));
    let mut wrong = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut wrong.observation else { panic!() };
    snapshot.observed_until = "2020-01-01T12:00:02Z".into();
    assert!(snapshot.is_valid());
    assert!(!admits(&wrong));

    let mut wrong = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut wrong.observation else { panic!() };
    snapshot.dataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation));
    assert!(!admits(&wrong));
    let mut wrong = source.clone();
    let SourceObservation::Snapshot {
        header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { execution, .. })),
        ..
    } = &mut wrong.observation
    else {
        panic!()
    };
    execution.observed_until = "2020-01-01T12:00:02Z".into();
    assert!(!admits(&wrong));
    let mut wrong = source;
    let snapshot = wrong.observation.snapshot().unwrap().clone();
    wrong.observation = SourceObservation::plain_snapshot(snapshot);
    assert!(!admits(&wrong));
}
