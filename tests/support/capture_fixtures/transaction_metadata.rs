//! One source-free corpus for native cache/SLRU/xmin evidence. These controlled rows are not native qualification.
use super::{
    ActivityObservation, ActivitySessionContext, ActivityWait, CollectionDescription, DiagnosticActivityRow,
    DiagnosticCheckpoint, DiagnosticEpisode, ExportedRecord, SessionNativeContext, SnapshotCaptureHeader,
    SnapshotDataset, SourceObservation, SourceReadExecutionScope, SourceReadFocus, SourceReadQuestion,
    StateSnapshotDescription, TelemetryRecord, observe_diagnostic_activity,
};
use crate::capture_fixtures::{activity::activity_observation, observations::retention_evidence};
use culprit_core::telemetry::{DiagnosticSignal, EngineSignal, NativeDataset, SourceReadAnswer};
use culprit_model::Counter;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, CaptureIdentity, CaptureRevision, NativeActivityIdentity, UtcInstant,
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::{BlockingRequestState, NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{DefinitionPayload, digest},
    time::SourceContinuity,
};
use culprit_model::{MeasurementScope, SourceState};
use culprit_postgres_knowledge::family::activity_point::BackendSample;
use culprit_postgres_knowledge::{
    retention::{CleanupHorizon, RetentionCoverage, RetentionSnapshot, RetentionSourceCoverage},
    source_question::PostgresAnswer,
    transaction_metadata::{
        POSTGRES_TRANSACTION_METADATA_SOURCE, PostgresSlruCounters, PostgresSlruKind, PostgresSubtransactionCache,
        PostgresTransactionMetadata, TransactionMetadataAnswer, TransactionMetadataWait,
    },
};
use culprit_postgres_portable::capture::PostgresDataset;
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::{
    ActivityBlockingStatus, ActivityPopulation, ActivitySnapshotDescription, DiagnosticCaptureRef,
    DiagnosticEvidenceRef, NativeReadContext, SourcePartition, activity::ActivityCounters,
    collector_fleet::ActivityPolicy,
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionMetadataCase {
    Overflow,
    ReducedCacheOverflow,
    Clear,
    UnknownCache,
    Partial,
    ChangedRequest,
    Standby,
    Empty,
    Unavailable,
    MultiXact,
}
impl TransactionMetadataCase {
    pub const ALL: &'static [Self] = &[
        Self::Overflow,
        Self::ReducedCacheOverflow,
        Self::Clear,
        Self::UnknownCache,
        Self::Partial,
        Self::ChangedRequest,
        Self::Standby,
        Self::Empty,
        Self::Unavailable,
        Self::MultiXact,
    ];
}
pub struct TransactionMetadataOriginal {
    pub source: CollectionDescription,
    pub original: ExportedRecord,
    pub episode: DiagnosticEpisode,
    pub focus: SourceReadFocus,
    pub execution: SourceReadExecutionScope,
}
fn actor(pid: &str, mechanism: Option<TransactionMetadataWait>) -> ActivityObservation {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let backend = format!("2020-01-01T11:00:{pid}.000000Z");
    let query = "2020-01-01T11:59:00Z";
    let mut actor = activity_observation(DefinitionPayload::sql_with_grammar(
        "SELECT payload FROM orders WHERE tenant=9541 AND token='transaction-private-canary'",
        roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap().grammar(),
    ));
    actor.key = ActivityKey {
        session: NativeActivityIdentity { id: pid.into(), generation: backend.clone() },
        request: Some(NativeActivityIdentity { id: "statement".into(), generation: query.into() }),
        transaction: None,
    };
    actor.statement_identity =
        Some(culprit_postgres_knowledge::family::activity::statement_identity(pid, &backend, query));
    actor.state = "active".into();
    actor.scope = ActivityScopeBasis::SessionDatabase;
    actor.command = None;
    actor.wait = mechanism.map(|mechanism| ActivityWait {
        class: Some(mechanism.class()),
        native_type: Some(
            match mechanism {
                TransactionMetadataWait::Subtransaction => "LWLock: SubtransSLRU",
                TransactionMetadataWait::MultiXact => "LWLock: MultiXactMemberSLRU",
            }
            .into(),
        ),
        identified_resources: vec![],
        resources: None,
        elapsed_ms: None,
        owners: vec![],
    });
    actor.blocking_status = ActivityBlockingStatus::Unknown;
    actor.waiting_on_lock = None;
    actor.elapsed_ms = Some(Counter::new(1000));
    actor.session_counters = ActivityCounters::default();
    actor.request_counters = Some(ActivityCounters::default());
    actor.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: BackendSample::lifecycle(false),
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(SessionNativeContext::Postgres(BackendSample {
            database_oid: Some("16384".into()),
            database_name: Some("db".into()),
            backend_type: Some("client backend".into()),
            ..Default::default()
        }))),
    }));
    assert!(actor.is_valid());
    actor
}
pub fn transaction_metadata_original(mechanism: TransactionMetadataWait) -> TransactionMetadataOriginal {
    transaction_metadata_original_at(mechanism, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z")
}
/// The poll that leads to the answer of this case. It saw a standby if the answer is from one.
pub fn transaction_metadata_original_of(case: TransactionMetadataCase) -> TransactionMetadataOriginal {
    let mechanism = if case == TransactionMetadataCase::MultiXact {
        TransactionMetadataWait::MultiXact
    } else {
        TransactionMetadataWait::Subtransaction
    };
    let writable = case != TransactionMetadataCase::Standby;
    original_in_role(mechanism, writable, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z")
}
/// What stays of the poll before this one, if it already showed the same wait. PostgreSQL doesn't say how long such a wait
/// lasts, so an incident begins when the second poll in a row shows it.
pub fn seen_by_the_poll_before(source: &CollectionDescription, actor: &ActivityObservation) -> DiagnosticCheckpoint {
    let mut source = source.clone();
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { unreachable!() };
    let at = UtcInstant::parse(&snapshot.at).unwrap().datetime() - std::time::Duration::from_secs(15);
    let at = UtcInstant::from_datetime(at).unwrap();
    for time in [&mut snapshot.observed_from, &mut snapshot.observed_until, &mut snapshot.at] {
        *time = at.to_string();
    }
    let capture = CaptureIdentity {
        observation_id: "the-poll-before".into(),
        revision: Some(CaptureRevision {
            outbox_id: digest(b"the poll before"),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&source.target.engine()).unwrap();
    let record = ExportedRecord::new_in(&source, &capture, actor.clone().into(), engine).unwrap();
    let manifest = digest(b"the manifest of the poll before");
    let reference = DiagnosticEvidenceRef::from_export(&source, &manifest, &record, 0).unwrap();
    let rows = [DiagnosticActivityRow { reference: &reference, observation: actor }];
    let (capture, policy) = (reference.capture_ref(), ActivityPolicy::default());
    let update = observe_diagnostic_activity(&source, &capture, &rows, None, &policy, at.as_str()).unwrap();
    let waits =
        |episode: &DiagnosticEpisode| matches!(episode.signal, DiagnosticSignal::Engine(EngineSignal::Postgres(_)));
    assert!(!update.checkpoint.episodes.iter().any(waits));
    update.checkpoint
}
pub fn transaction_metadata_original_at(
    mechanism: TransactionMetadataWait,
    at: &str,
    analyzed_at: &str,
) -> TransactionMetadataOriginal {
    original_in_role(mechanism, true, at, analyzed_at)
}
fn original_in_role(
    mechanism: TransactionMetadataWait,
    writable: bool,
    at: &str,
    analyzed_at: &str,
) -> TransactionMetadataOriginal {
    let roster = culprit_portable_roster::builtin_roster();
    let actor = actor("42", Some(mechanism));
    let source = CollectionDescription {
        target: culprit_model::DatabaseIdentity::server(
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
                namespace: NativeIdentity::new("transaction-metadata-cluster"),
                native: NativeIdentity::new("transaction-metadata-member"),
            }),
            epoch: Some("transaction-metadata-process".into()),
        },
        source: "postgres-activity".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            epoch: Some("transaction-metadata-process".into()),
            database_writable: Some(writable),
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
    let capture = CaptureIdentity {
        observation_id: "transaction-metadata-original".into(),
        revision: Some(CaptureRevision {
            outbox_id: digest(b"transaction-metadata-outbox"),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let original = ExportedRecord::new_in(
        &source,
        &capture,
        actor.clone().into(),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let basis =
        DiagnosticEvidenceRef::from_export(&source, &digest(b"transaction-metadata-original-manifest"), &original, 0)
            .unwrap();
    let update = observe_diagnostic_activity(
        &source,
        &basis.capture_ref(),
        &[DiagnosticActivityRow { reference: &basis, observation: &actor }],
        Some(&seen_by_the_poll_before(&source, &actor)),
        &ActivityPolicy::default(),
        analyzed_at,
    )
    .unwrap();
    let [episode] = update.checkpoint.episodes.as_slice() else {
        panic!("only the direct native metadata wait is observed");
    };
    let episode = episode.clone();
    let focus = episode
        .source_read_focus(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata))
        .unwrap()
        .unwrap();
    let execution =
        SourceReadExecutionScope::from_context(focus.question, &source.source_read_context().unwrap()).unwrap();
    TransactionMetadataOriginal { source, original, episode, focus, execution }
}
fn slrus() -> Vec<PostgresSlruCounters> {
    [
        (PostgresSlruKind::Subtransaction, "subtransaction"),
        (PostgresSlruKind::MultiXactMember, "multixact_member"),
        (PostgresSlruKind::MultiXactOffset, "multixact_offset"),
    ]
    .into_iter()
    .map(|(kind, name)| PostgresSlruCounters {
        kind,
        native_name: name.into(),
        observed_at: "2020-01-01T12:00:03Z".into(),
        stats_reset: Some("2020-01-01T10:00:00Z".into()),
        blocks_zeroed: Some(Counter::new(0)),
        blocks_hit: Some(Counter::new(9_223_372_036_854_775_807)),
        blocks_read: Some(Counter::new(42)),
        blocks_written: Some(Counter::new(2)),
        blocks_exists: Some(Counter::new(0)),
        flushes: Some(Counter::new(1)),
        truncates: Some(Counter::new(0)),
    })
    .collect()
}
pub fn transaction_metadata_result(
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
    case: TransactionMetadataCase,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    transaction_metadata_result_at(
        focus,
        execution,
        case,
        "2020-01-01T12:00:02Z",
        "2020-01-01T12:00:03Z",
        "2020-01-01T12:00:04Z",
    )
}
pub fn transaction_metadata_result_at(
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
    case: TransactionMetadataCase,
    from: &str,
    at: &str,
    until: &str,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    use TransactionMetadataCase::*;
    let culprit_core::telemetry::SourceReadPrerequisite::Postgres(proof) = &focus.prerequisite else { panic!() };
    let (key, _, mechanism) = proof.participant().expect("the question is about a request");
    let mut caches = vec![
        PostgresSubtransactionCache {
            backend_id: 7,
            actor: actor("42", Some(mechanism)),
            transaction_started_at: Some("2020-01-01T11:30:00Z".into()),
            cached_subxids: Some(0),
            overflowed: Some(false),
        },
        PostgresSubtransactionCache {
            backend_id: 12,
            actor: actor("43", None),
            transaction_started_at: Some("2020-01-01T11:30:00Z".into()),
            cached_subxids: Some(if case == ReducedCacheOverflow { 3 } else { 64 }),
            overflowed: Some(true),
        },
    ];
    if case == Clear {
        caches.truncate(1);
        caches[0].cached_subxids = Some(64);
    }
    if case == Standby {
        caches.truncate(1);
    }
    if case == UnknownCache {
        caches.truncate(1);
        caches[0].overflowed = None;
        caches[0].cached_subxids = None;
    }
    let coverage = RetentionCoverage {
        native_sources: vec!["pg_stat_activity".into(), "pg_replication_slots".into(), "pg_prepared_xacts".into()],
        qualified_horizons: if case == Standby { vec![] } else { vec![CleanupHorizon::Data, CleanupHorizon::Catalog] },
    };
    let (_, retained) = retention_evidence();
    let mut holders = retained
        .into_iter()
        .filter_map(|record| match record {
            TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                        culprit_postgres_knowledge::facts::PostgresFact::Retention(holder),
                    )),
                ..
            }) => Some(*holder),
            _ => None,
        })
        .collect::<Vec<_>>();
    for holder in &mut holders {
        holder.observed_at = at.into();
    }
    let retention = RetentionSnapshot {
        holders,
        sources: coverage
            .native_sources
            .iter()
            .map(|name| RetentionSourceCoverage {
                source: name.clone(),
                state: if case == Partial {
                    SourceState::Partial
                } else if name == "pg_replication_slots" {
                    SourceState::Collected
                } else {
                    SourceState::Empty
                },
            })
            .collect(),
        coverage,
    };
    let mut point = PostgresTransactionMetadata {
        observed_at: at.into(),
        database_oid: "16384".into(),
        database: "db".into(),
        focus: key.clone(),
        request_end: if case == ChangedRequest {
            BlockingRequestState::Changed
        } else {
            BlockingRequestState::SameStatement
        },
        cache_rows: if case == Partial { 3 } else { caches.len() as u32 },
        cache_limited: case == Partial,
        caches,
        slrus: slrus()
            .into_iter()
            .map(|mut row| {
                row.observed_at = at.into();
                row
            })
            .collect(),
        retainer_rows: retention.holders.len() as u32,
        retention,
        retainer_limited: false,
    };
    if case == Partial {
        point.retention.sources.iter_mut().for_each(|source| source.state = SourceState::Partial);
    }
    let mut records = vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
        POSTGRES_TRANSACTION_METADATA_SOURCE,
        point.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::PostgresTransactionMetadata(Box::new(point)),
        )),
    ))];
    if matches!(case, Empty | Unavailable) {
        records.clear();
    }
    let mut coverage = if case == Unavailable {
        StateSourceCoverage::unavailable(
            POSTGRES_TRANSACTION_METADATA_SOURCE.into(),
            culprit_model::ErrorCode::PermissionDenied,
            None,
        )
    } else {
        StateSourceCoverage::observed(
            POSTGRES_TRANSACTION_METADATA_SOURCE.into(),
            records.len() as u32,
            !matches!(case, Partial | UnknownCache | ChangedRequest),
        )
    };
    if case == Partial {
        coverage.stopped = Some(CollectionStop::RowLimit);
    }
    let context = NativeReadContext {
        target: focus.target.clone(),
        partition: execution.partition().clone(),
        database_writable: execution.database_writable(),
        observed_from: from.into(),
        observed_until: until.into(),
    };
    let source = CollectionDescription {
        target: focus.target.clone(),
        partition: SourcePartition::Target,
        source: POSTGRES_TRANSACTION_METADATA_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Postgres(PostgresDataset::TransactionMetadata)),
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: records.len() as u32,
                sources: vec![coverage],
            },
            focus.question,
            focus.key().unwrap(),
            Box::new(context),
        ),
    };
    assert!(source.partition_is_consistent());
    assert!(records.iter().all(TelemetryRecord::is_valid));
    (source, records)
}
pub fn transaction_metadata_evidence(case: TransactionMetadataCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let original = transaction_metadata_original_of(case);
    transaction_metadata_result(&original.focus, &original.execution, case)
}
pub fn transaction_metadata_answer(
    case: TransactionMetadataCase,
) -> (TransactionMetadataAnswer, Option<PostgresTransactionMetadata<ActivityObservation>>) {
    let roster = culprit_portable_roster::builtin_roster();
    let original = transaction_metadata_original_of(case);
    let (source, rows) = transaction_metadata_result(&original.focus, &original.execution, case);
    let capture = CaptureIdentity {
        observation_id: "transaction-metadata-result".into(),
        revision: original.original.capture.revision.clone(),
    };
    let result = DiagnosticCaptureRef {
        capture: capture.clone(),
        manifest_sha256: digest(b"transaction-metadata-result-manifest").into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    let exports = rows
        .into_iter()
        .map(|record| {
            ExportedRecord::new_in(&source, &capture, record, roster.require(&source.target.engine()).unwrap()).unwrap()
        })
        .collect::<Vec<_>>();
    let references = exports
        .iter()
        .enumerate()
        .map(|(ordinal, row)| {
            DiagnosticEvidenceRef::from_export(&source, &result.manifest_sha256, row, ordinal as u32).unwrap()
        })
        .collect::<Vec<_>>();
    let pairs = references.iter().zip(&exports).collect::<Vec<_>>();
    let SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(answer)) =
        original.focus.answer_from_originals(&original.source, &original.original, &source, &result, &pairs).unwrap()
    else {
        panic!("expected TransactionMetadata")
    };
    let answer = *answer;
    let point = exports.first().map(|row| {
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                    culprit_postgres_knowledge::facts::PostgresFact::PostgresTransactionMetadata(point),
                )),
            ..
        }) = &row.record
        else {
            unreachable!()
        };
        point.as_ref().clone()
    });
    (answer, point)
}

/// Independent canonical point inputs; they confer no native wait or cost qualification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionMetadataSlruCase {
    Continued,
    Zero,
    UnknownReset,
    ChangedReset,
    ResetAfterPoint,
    Decreased,
    MissingCounter,
    Partial,
    ForeignMember,
    Restart,
    ChangedRole,
    Overlapping,
    LatePoint,
}
impl TransactionMetadataSlruCase {
    pub const ALL: &'static [Self] = &[
        Self::Continued,
        Self::Zero,
        Self::UnknownReset,
        Self::ChangedReset,
        Self::ResetAfterPoint,
        Self::Decreased,
        Self::MissingCounter,
        Self::Partial,
        Self::ForeignMember,
        Self::Restart,
        Self::ChangedRole,
        Self::Overlapping,
        Self::LatePoint,
    ];
}
pub fn transaction_metadata_slru_pair(
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
    case: TransactionMetadataSlruCase,
) -> [(CollectionDescription, Vec<TelemetryRecord>); 2] {
    use TransactionMetadataSlruCase::*;
    let before = transaction_metadata_slru_original();
    let (mut earlier, mut rows) = transaction_metadata_result(
        &before.focus,
        &before.execution,
        if case == Partial { TransactionMetadataCase::Partial } else { TransactionMetadataCase::Overflow },
    );
    let (later, current) = transaction_metadata_result(focus, execution, TransactionMetadataCase::Overflow);
    let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } =
        &mut earlier.observation
    else {
        unreachable!()
    };
    let execution = &mut header.execution;
    let (from, at, until) = match case {
        Overlapping => ("2020-01-01T12:00:01Z", "2020-01-01T12:00:02Z", "2020-01-01T12:00:03Z"),
        LatePoint => ("2020-01-01T12:00:05Z", "2020-01-01T12:00:06Z", "2020-01-01T12:00:07Z"),
        _ => ("2020-01-01T11:59:54Z", "2020-01-01T11:59:55Z", "2020-01-01T11:59:56Z"),
    };
    execution.observed_from = from.into();
    execution.observed_until = until.into();
    snapshot.observed_from = from.into();
    snapshot.observed_until = until.into();
    if case == ForeignMember {
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut execution.partition else {
            unreachable!()
        };
        member.native = NativeIdentity::new("another-transaction-metadata-member");
    }
    if case == Restart {
        let SourcePartition::InstanceLocal { epoch, .. } = &mut execution.partition else { unreachable!() };
        *epoch = Some("another-native-process".into());
    }
    if case == ChangedRole {
        execution.database_writable = Some(false);
    }
    let TelemetryRecord::Operational(row) = &mut rows[0] else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::PostgresTransactionMetadata(point),
    )) = &mut row.body
    else {
        unreachable!()
    };
    point.observed_at = at.into();
    // Another point's actor/xmin evidence is deliberately distinguishable and must never be projected as
    // the answered request's candidate/retainer population by an SLRU-only comparison.
    point.caches[1].actor = actor("49", None);
    for holder in &mut point.retention.holders {
        holder.observed_at = at.into();
        for horizon in &mut holder.horizons {
            horizon.native_value = "9999".into();
        }
    }
    for counter in &mut point.slrus {
        counter.observed_at = at.into();
        if !matches!(case, Zero | LatePoint) {
            counter.blocks_hit = Some(Counter::new(9_223_372_036_854_775_800));
            counter.blocks_read = Some(Counter::new(40));
            counter.blocks_written = Some(Counter::new(1));
        }
        if case == LatePoint {
            counter.blocks_read = Some(Counter::new(45));
        }
    }
    match case {
        UnknownReset => point.slrus[0].stats_reset = None,
        ChangedReset => point.slrus[0].stats_reset = Some("2020-01-01T10:00:00.000001Z".into()),
        ResetAfterPoint => point.slrus[0].stats_reset = Some("2020-01-01T12:00:00Z".into()),
        Decreased => point.slrus[0].blocks_read = Some(Counter::new(43)),
        MissingCounter => point.slrus[0].blocks_read = None,
        _ => (),
    }
    row.key = point.key().unwrap();
    assert!(rows.iter().all(TelemetryRecord::is_valid));
    assert!(
        matches!(&rows[0],TelemetryRecord::Operational(culprit_core::Observation { body:culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(culprit_postgres_knowledge::facts::PostgresFact::PostgresTransactionMetadata(point))), .. }) if point.answers(&earlier))
    );
    [(earlier, rows), (later, current)]
}

pub fn transaction_metadata_slru_original() -> TransactionMetadataOriginal {
    transaction_metadata_original_at(TransactionMetadataWait::MultiXact, "2020-01-01T11:59:50Z", "2020-01-01T11:59:51Z")
}

pub mod continuation;
