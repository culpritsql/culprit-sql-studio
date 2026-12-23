use super::{CollectionDescription, MssqlWorkerStarvationPoint, worker_point_fits_source};
use crate::telemetry::{
    ActivityObservation, ExportedRecord, SnapshotCaptureHeader, SourceObservation, SourceReadExecutionScope,
    SourceReadQuestion, StateSnapshotDescription, TelemetryRecord,
};
use crate::telemetry::{NativeDataset, SnapshotDataset};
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
use culprit_protocol::source_read::SharedReadAuthority;
use culprit_protocol::{CollectionTarget, SourcePartition};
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
        crate::source_id::WORKER_QUEUE,
        "worker-tasks",
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::Queue(QueueSample {
            kind: QueueKind::WorkerTasks,
            count: Counter::new(1),
            scope: culprit_model::MeasurementScope::Database,
            unattributed_count: Counter::new(0),
            longest_wait_ms: Some(Counter::new(100)),
            minimum_wait_ms: 100,
        })),
    )
}

#[test]
fn a_worker_queue_cannot_be_exported_as_grants_or_as_the_answer_to_an_unasked_question() {
    use culprit_protocol::captured_snapshot::CapturedPopulation;

    let owner = point::<ActivityObservation>().context;
    let roster = culprit_portable_roster::builtin_roster();
    let engine = crate::test_support::engine(&roster, &owner.target.engine());
    let capture = CaptureIdentity { observation_id: "worker-queue".into(), revision: None };
    for (dataset, label, key, expected) in [
        (SnapshotDataset::Operational, crate::source_id::WORKER_QUEUE, "worker-tasks", true),
        (SnapshotDataset::Operational, crate::source_id::PENDING_GRANTS, "worker-tasks", false),
        (SnapshotDataset::Operational, crate::source_id::WORKER_QUEUE, "memory-grants", false),
        (
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WorkerStarvation)),
            crate::source_id::WORKER_QUEUE,
            "worker-tasks",
            false,
        ),
    ] {
        let source = CollectionDescription {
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
        };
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

#[test]
fn positive_worker_queue_is_not_a_task_count_foreign_source_or_absence_claim() {
    let row = worker_queue();
    assert!(row.mssql_has_positive_worker_queue());
    let mut wrong = row.clone();
    wrong.source = crate::source_id::PENDING_GRANTS.into();
    assert!(!wrong.mssql_has_positive_worker_queue());
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::Queue(queue))) =
        &mut wrong.body
    else {
        panic!()
    };
    queue.kind = QueueKind::MemoryGrants;
    assert!(!wrong.mssql_has_positive_worker_queue());
    let mut zero = row;
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::Queue(queue))) =
        &mut zero.body
    else {
        panic!()
    };
    queue.count = Counter::new(0);
    queue.longest_wait_ms = None;
    assert!(!zero.mssql_has_positive_worker_queue());
}

#[test]
fn source_binding_requires_this_question_dataset_clock_and_native_member_without_snapshot_fallback() {
    let roster = culprit_portable_roster::builtin_roster();
    let point: MssqlWorkerStarvationPoint = point();
    let source = CollectionDescription {
        target: point.context.target.clone(),
        partition: SourcePartition::Target,
        source: crate::source_id::WORKER_QUEUE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WorkerStarvation)),
                observed_from: point.context.observed_from.clone(),
                observed_until: point.context.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(crate::source_id::WORKER_QUEUE.into(), 1)],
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
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            record.clone(),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_ok()
    );
    assert!(worker_point_fits_source(&point, &source));
    // The local queue's shared member is valid in its own right. It cannot replace this database read's target.
    let mut wrong = source.clone();
    wrong.target = CollectionTarget::Shared(point.worker_scope.clone());
    assert!(wrong.target.is_valid());
    assert!(!worker_point_fits_source(&point, &wrong));
    let mut wrong = source.clone();
    wrong.partition = point.context.partition.clone();
    assert!(!worker_point_fits_source(&point, &wrong));
    let mut wrong = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut wrong.observation else { panic!() };
    snapshot.observed_until = "2020-01-01T12:00:02Z".into();
    assert!(snapshot.is_valid());
    assert!(!worker_point_fits_source(&point, &wrong));

    let mut wrong = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut wrong.observation else { panic!() };
    snapshot.dataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation));
    assert!(
        ExportedRecord::new_in(
            &wrong,
            &capture,
            record.clone(),
            crate::test_support::engine(&roster, &wrong.target.engine())
        )
        .is_err()
    );
    let mut wrong = source.clone();
    let SourceObservation::Snapshot {
        header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { execution, .. })),
        ..
    } = &mut wrong.observation
    else {
        panic!()
    };
    execution.observed_until = "2020-01-01T12:00:02Z".into();
    assert!(
        ExportedRecord::new_in(
            &wrong,
            &capture,
            record.clone(),
            crate::test_support::engine(&roster, &wrong.target.engine())
        )
        .is_err()
    );
    let mut wrong = source;
    let snapshot = wrong.observation.snapshot().unwrap().clone();
    wrong.observation = SourceObservation::plain_snapshot(snapshot);
    assert!(!worker_point_fits_source(&point, &wrong));
}
