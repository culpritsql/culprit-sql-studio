use super::{
    BlockingRequestState, DatabaseIdentity, DiagnosticEpisode, NativeIdentity, SourceObservation, SourcePartition,
    SourceReadAnswer, SourceReadFocus, SourceReadQuestion, SourceReadStageState, TelemetryRecord,
    TransactionMetadataAnswer, cache, digest, slru,
};
use crate::telemetry::EngineSignal;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    ActivityObservation, ActivityWait, CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticActivityRow,
    DiagnosticCheckpoint, DiagnosticSignal, ExportedRecord, SnapshotDataset, StateSnapshotDescription,
    observe_diagnostic_activity,
};
use culprit_model::MeasurementScope;
use culprit_model::{
    CaptureIdentity, CaptureRevision, Counter, SharedResourceIdentity, SharedResourceKind, SourceContinuity,
    StateSourceCoverage,
};
use culprit_postgres_knowledge::diagnostic_signal::PostgresDiagnosticSignal;
use culprit_postgres_knowledge::{
    retention::{RetentionCoverage, RetentionSnapshot, RetentionSourceCoverage},
    source_question::PostgresAnswer,
    transaction_metadata::{POSTGRES_TRANSACTION_METADATA_SOURCE, PostgresSlruKind, PostgresTransactionMetadata},
};
use culprit_postgres_portable::capture::PostgresDataset;
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::ActivityWaitClass;
use culprit_protocol::{ActivityPopulation, ActivitySnapshotDescription, collector_fleet::ActivityPolicy};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};
pub(super) struct Trial {
    pub source: CollectionDescription,
    pub original: ExportedRecord,
    pub point_source: CollectionDescription,
    pub point: ExportedRecord,
    pub answer: TransactionMetadataAnswer,
    pub checkpoint: DiagnosticCheckpoint,
}
fn capture(sequence: u64) -> CaptureIdentity {
    CaptureIdentity {
        observation_id: format!("metadata-observation-{sequence}"),
        revision: Some(CaptureRevision {
            outbox_id: digest(b"metadata-observation-outbox"),
            owner_epoch: "1".into(),
            sequence: sequence.to_string(),
        }),
    }
}
pub(super) fn exported(
    source: &CollectionDescription,
    row: TelemetryRecord,
    sequence: u64,
) -> (ExportedRecord, DiagnosticEvidenceRef) {
    let roster = culprit_portable_roster::builtin_roster();
    let row = ExportedRecord::new_in(
        source,
        &capture(sequence),
        row,
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    let reference =
        DiagnosticEvidenceRef::from_export(source, &digest(sequence.to_string().as_bytes()), &row, 0).unwrap();
    (row, reference)
}
pub(super) fn parent(at: &str) -> (CollectionDescription, ActivityObservation) {
    let mut actor = cache(Some(0), Some(false)).actor;
    let request = actor.key.request.as_ref().unwrap();
    actor.statement_identity = Some(culprit_postgres_knowledge::family::activity::statement_identity(
        &actor.key.session.id,
        &actor.key.session.generation,
        &request.generation,
    ));
    actor.wait = Some(ActivityWait {
        class: Some(ActivityWaitClass::SubtransactionMetadata),
        native_type: Some("LWLock: SubtransSLRU".into()),
        identified_resources: vec![],
        resources: None,
        elapsed_ms: None,
        owners: vec![],
    });
    let source = CollectionDescription {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "db",
            "fixture.invalid",
            5432,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::POSTGRES,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("metadata-cluster"),
                native: NativeIdentity::new("metadata-member"),
            }),
            epoch: Some("metadata-native-process".into()),
        },
        source: "postgres-activity".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            epoch: Some("metadata-native-process".into()),
            database_writable: Some(true),
            observed_from: at.into(),
            observed_until: at.into(),
            at: at.into(),
            scope: MeasurementScope::Database,
            population: ActivityPopulation::ClientBackends,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::collected("postgres-activity".into(), 1),
        }),
    };
    (source, actor)
}
pub(super) fn point(
    focus: &SourceReadFocus,
    source: &CollectionDescription,
    actor: &ActivityObservation,
    from: &str,
    at: &str,
    until: &str,
    sequence: u64,
) -> (CollectionDescription, ExportedRecord, DiagnosticEvidenceRef) {
    let mut context = source.activity_read_context().unwrap();
    context.observed_from = from.into();
    context.observed_until = until.into();
    let source = CollectionDescription {
        target: source.target.clone(),
        partition: SourcePartition::Target,
        source: POSTGRES_TRANSACTION_METADATA_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Postgres(PostgresDataset::TransactionMetadata)),
                records: 1,
                observed_from: from.into(),
                observed_until: until.into(),
                sources: vec![StateSourceCoverage::observed(POSTGRES_TRANSACTION_METADATA_SOURCE.into(), 1, false)],
            },
            SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
            focus.key().unwrap(),
            Box::new(context),
        ),
    };
    let mut cache = cache(Some(0), Some(false));
    cache.actor = actor.clone();
    let slrus = [
        (PostgresSlruKind::Subtransaction, "subtransaction"),
        (PostgresSlruKind::MultiXactMember, "multixact_member"),
        (PostgresSlruKind::MultiXactOffset, "multixact_offset"),
    ]
    .into_iter()
    .map(|(kind, name)| {
        let mut row = slru();
        row.kind = kind;
        row.native_name = name.into();
        row.observed_at = at.into();
        row
    })
    .collect();
    let point = PostgresTransactionMetadata {
        observed_at: at.into(),
        database_oid: "42".into(),
        database: "db".into(),
        focus: actor.key.clone(),
        request_end: BlockingRequestState::SameStatement,
        caches: vec![cache],
        cache_rows: 1,
        cache_limited: false,
        slrus,
        retention: RetentionSnapshot {
            holders: vec![],
            sources: vec![RetentionSourceCoverage {
                source: "pg_stat_activity".into(),
                state: culprit_model::coverage::SourceState::Empty,
            }],
            coverage: RetentionCoverage { native_sources: vec!["pg_stat_activity".into()], qualified_horizons: vec![] },
        },
        retainer_rows: 0,
        retainer_limited: false,
    };
    assert!(point.answers(&source));
    let row = TelemetryRecord::Operational(crate::Observation::sample(
        POSTGRES_TRANSACTION_METADATA_SOURCE,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::PostgresTransactionMetadata(Box::new(point)),
        )),
    ));
    let (row, reference) = exported(&source, row, sequence);
    (source, row, reference)
}
/// The server doesn't say how long this wait lasts. So an incident begins when the second poll in a row shows it.
fn seen_by_the_poll_before(at: &str) -> DiagnosticCheckpoint {
    let (source, actor) = parent(at);
    let (_, reference) = exported(&source, actor.clone().into(), 90);
    let rows = [DiagnosticActivityRow { reference: &reference, observation: &actor }];
    let capture = reference.capture_ref();
    let update = observe_diagnostic_activity(&source, &capture, &rows, None, &ActivityPolicy::default(), at).unwrap();
    let waits =
        |episode: &DiagnosticEpisode| matches!(episode.signal, DiagnosticSignal::Engine(EngineSignal::Postgres(_)));
    assert!(!update.checkpoint.episodes.iter().any(waits));
    update.checkpoint
}
pub(super) fn trial() -> Trial {
    trial_with_end(BlockingRequestState::SameStatement)
}
pub(super) fn trial_with_end(end: BlockingRequestState) -> Trial {
    let (source, actor) = parent("2020-01-01T12:00:00Z");
    let (original, reference) = exported(&source, actor.clone().into(), 1);
    let mut update = observe_diagnostic_activity(
        &source,
        &reference.capture_ref(),
        &[DiagnosticActivityRow { reference: &reference, observation: &actor }],
        Some(&seen_by_the_poll_before("2020-01-01T11:59:45Z")),
        &ActivityPolicy::default(),
        "2020-01-01T12:00:01Z",
    )
    .unwrap();
    let index = update
        .checkpoint
        .episodes
        .iter()
        .position(|episode| {
            matches!(
                episode.signal,
                DiagnosticSignal::Engine(EngineSignal::Postgres(
                    PostgresDiagnosticSignal::TransactionMetadataWait { .. }
                ))
            )
        })
        .unwrap();
    let episode = &update.checkpoint.episodes[index];
    let focus = episode
        .source_read_focus(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata))
        .unwrap()
        .unwrap();
    let (point_source, mut point, _) =
        point(&focus, &source, &actor, "2020-01-01T12:00:02Z", "2020-01-01T12:00:03Z", "2020-01-01T12:00:04Z", 2);
    let TelemetryRecord::Operational(crate::Observation {
        body:
            crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                culprit_postgres_knowledge::facts::PostgresFact::PostgresTransactionMetadata(native),
            )),
        ..
    }) = &mut point.record
    else {
        panic!()
    };
    native.request_end = end;
    let (point, result) = exported(&point_source, point.record, 2);
    let SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(answer)) = focus
        .answer_from_originals(&source, &original, &point_source, &result.capture_ref(), &[(&result, &point)])
        .unwrap()
    else {
        panic!("expected TransactionMetadata")
    };
    let answer = *answer;
    update.checkpoint.episodes[index] = episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(
            &focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(Box::new(
                    answer.clone(),
                )))),
            },
        )
        .unwrap();
    Trial { source, original, point_source, point, answer, checkpoint: update.checkpoint }
}
pub(super) fn recorded(
    trial: &Trial,
    source: CollectionDescription,
    record: TelemetryRecord,
    at: &str,
    sequence: u64,
) -> (DiagnosticEpisode, CollectionDescription, ExportedRecord, DiagnosticEvidenceRef) {
    let (row, reference) = exported(&source, record, sequence);
    let TelemetryRecord::Activity(actor) = &row.record else { panic!() };
    let update = observe_diagnostic_activity(
        &source,
        &reference.capture_ref(),
        &[DiagnosticActivityRow { reference: &reference, observation: actor }],
        Some(&trial.checkpoint),
        &ActivityPolicy::default(),
        at,
    )
    .unwrap();
    let original_id = trial
        .checkpoint
        .episodes
        .iter()
        .find(|episode| {
            matches!(
                episode.signal,
                DiagnosticSignal::Engine(EngineSignal::Postgres(
                    PostgresDiagnosticSignal::TransactionMetadataWait { .. }
                ))
            )
        })
        .unwrap()
        .id
        .clone();
    let episode = update
        .checkpoint
        .episodes
        .iter()
        .find(|episode| episode.id == original_id)
        .cloned()
        .or_else(|| {
            update
                .revisions
                .iter()
                .find(|revision| revision.episode.id == original_id)
                .map(|revision| revision.episode.clone())
        })
        .unwrap();
    (episode, source, row, reference)
}
pub(super) fn fresh(
    trial: &Trial,
    at: &str,
    sequence: u64,
) -> (DiagnosticEpisode, CollectionDescription, ExportedRecord, DiagnosticEvidenceRef) {
    let (source, actor) = parent(at);
    recorded(trial, source, actor.into(), at, sequence)
}
pub(super) fn continuation(
    episode: &DiagnosticEpisode,
    source: &CollectionDescription,
    row: &ExportedRecord,
    reference: &DiagnosticEvidenceRef,
) -> SourceReadFocus {
    SourceReadFocus::from_followup_input(
        SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
        episode,
        source,
        reference,
        row,
    )
    .unwrap()
    .unwrap()
}
/// One poll without the wait says nothing, so the polls before it saw nobody wait for a quarter of an hour either.
pub(super) fn recover_after_quiet_minutes(trial: &Trial, episode: DiagnosticEpisode, at: &str) -> DiagnosticEpisode {
    let mut watch = trial.checkpoint.watches.of(&episode.scope.partition).unwrap().clone();
    watch.reached.polls += 16;
    watch.reached.covered_ms = Counter::new(watch.reached.covered_ms.get() + 16 * 60_000);
    let (mut source, _) = parent(at);
    let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    frame.native_rows = 0;
    frame.observations = 0;
    frame.coverage = StateSourceCoverage::collected(source.source.clone(), 0);
    let previous = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: episode.scope.target.clone(),
        input: episode.latest.capture_ref(),
        watches: watch.into(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![episode.clone()],
    };
    let input = DiagnosticCaptureRef {
        capture: capture(8),
        manifest_sha256: digest(b"complete native empty activity manifest").into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    let update =
        observe_diagnostic_activity(&source, &input, &[], Some(&previous), &ActivityPolicy::default(), at).unwrap();
    update.revisions.into_iter().find(|revision| revision.episode.id == episode.id).unwrap().episode
}
