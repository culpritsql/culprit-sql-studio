use super::{
    ActivitySessionContext, CaptureIdentity, CaptureRevision, CollectionBudget, CollectionDescription,
    CollectionRequest, CollectionSelection, CollectionSubject, DatabaseIdentity, DiagnosticAnalysisIssue,
    DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEpisode, DiagnosticEvidenceRef, DiagnosticFocus,
    DiagnosticLifecycle, DiagnosticRecoveryProof, DiagnosticReport, DiagnosticRevision, DiagnosticSignal,
    ExportedRecord, MssqlPrerequisite, NativeIdentity, NativeReadContext, SessionLifecycle, SnapshotCaptureHeader,
    SnapshotDataset, SourceContinuity, SourceObservation, SourcePartition, SourceReadExecutionScope, SourceReadFocus,
    SourceReadHeader, SourceReadPrerequisite, SourceReadQuestion, SourceReadStageState, StateSnapshotDescription,
    StateSourceCoverage, TelemetryRecord, digest,
};
use crate::telemetry::DiagnosticFocusPlan;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    DiagnosticCheckpoint, DiagnosticObservationUpdate, DiagnosticOriginalCondition, DiagnosticOriginalRow,
    TaskSpaceObservation, observe_diagnostic_original,
};
use crate::telemetry::{MssqlAnswer, SourceReadAnswer};
use culprit_model::Counter;
use culprit_model::NativeActivityIdentity;
use culprit_mssql::{
    operations::transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction},
    request_work::task_space::{TaskRequestCheck, TaskRequestState},
    source_read::temporary::{TemporaryResourceAnswer, TemporaryResourceContribution, TemporaryResourceMechanism},
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mssql_portable::reports::task_space::TaskSpaceIdentity;

struct Fixture {
    source: CollectionDescription,
    original: ExportedRecord,
    episode: DiagnosticEpisode,
    focus: SourceReadFocus,
    execution: SourceReadExecutionScope,
}
fn fixture(snapshot_protector: bool) -> Fixture {
    let roster = culprit_portable_roster::builtin_roster();
    let mut context = super::super::super::native_read_context::tests::read_context();
    context.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "sample", "owned.invalid", 1433, None)
            .into();
    let source = CollectionDescription {
        target: context.target.clone(),
        partition: context.partition.clone(),
        source: "native-cleanup-capture".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::local_resource(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Cleanup,
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::observed("native-cleanup-horizon".into(), 1, true)],
            },
            true,
        ),
    };
    let transaction = MssqlCleanupTransaction {
        session: NativeActivityIdentity { id: "57".into(), generation: "2020-01-01T10:00:00.003".into() },
        transaction: NativeActivityIdentity { id: "1001".into(), generation: "2020-01-01T11:00:00.003".into() },
        observed_time_without_offset: "2020-01-01T12:00:00.003".into(),
        age_seconds: Some(Counter::new(3600)),
        program: None,
        native_status: None,
        log_record_count: Some(Counter::new(1)),
        log_bytes_used: Some(Counter::new(9_007_199_254_740_993)),
        begin_lsn: None,
        row_version_participant: snapshot_protector,
        snapshot_isolation: snapshot_protector.then_some(true),
        transaction_sequence_number: snapshot_protector.then(|| Counter::new(123)),
        versioning_age_seconds: snapshot_protector.then(|| Counter::new(300)),
    };
    let capture = capture("cleanup-original");
    let original = ExportedRecord::new_in(
        &source,
        &capture,
        TelemetryRecord::Operational(crate::Observation::sample(
            "native-cleanup-horizon",
            "native-oldest-boundary",
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCleanupHorizon(MssqlCleanupHorizon {
                    oldest_confirmed: Some(Box::new(transaction)),
                    oldest_unattributed_versioning: None,
                }),
            )),
        )),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    let reference =
        DiagnosticEvidenceRef::from_export(&source, &digest(b"cleanup-original-manifest"), &original, 0).unwrap();
    let condition = DiagnosticOriginalCondition::from_record(&source, &original.record).unwrap();
    let mut episode = DiagnosticEpisode::start(
        source.diagnostic_scope().unwrap(),
        DiagnosticSignal::OriginalObservation { condition, native_key: original.record.native_identity() },
        culprit_model::UtcInstant::parse(&context.observed_until).unwrap(),
        reference.clone(),
    )
    .unwrap();
    episode.report = Some(DiagnosticReport::OriginalObservation {
        observation: reference,
        peers: vec![],
        left_out: 0,
        definitions: vec![],
        compared_with: None,
        verdict: None,
    });
    episode.analysis = DiagnosticAnalysisStatus::Unresolved;
    episode.issue = Some(DiagnosticAnalysisIssue::Unsupported);
    let focus = episode
        .source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors))
        .unwrap()
        .unwrap();
    let execution = SourceReadExecutionScope::from_context(focus.question, &context).unwrap();
    assert!(episode.is_valid());
    Fixture { source, original, episode, focus, execution }
}
pub(super) fn capture(id: &str) -> CaptureIdentity {
    CaptureIdentity {
        observation_id: id.into(),
        revision: Some(CaptureRevision {
            outbox_id: "original-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    }
}
fn task(execution: u32) -> TaskSpaceObservation {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut request = super::super::super::activity::tests::request("42");
    request.statement = culprit_model::plan::DefinitionPayload::sql_with_grammar(
        "SELECT value FROM dbo.items WHERE id=9274",
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
    );
    request.statement_identity = Some(NativeIdentity::new("original-statement-handle"));
    TaskSpaceObservation {
        source: culprit_mssql::read_sources::activity::TASK_SPACE.id.into(),
        observed_at: "2020-01-01T12:00:02.2Z".into(),
        task: TaskSpaceIdentity {
            session_id: "42".into(),
            request_id: "0".into(),
            execution_context_id: execution.to_string(),
        },
        native_database_id: "2".into(),
        bytes_per_page: 8192,
        user_allocated_pages: Some(Counter::new(9_007_199_254_740_993)),
        user_deallocated_pages: Some(Counter::new(9_007_199_254_740_993)),
        internal_allocated_pages: Some(Counter::new(32)),
        internal_deallocated_pages: Some(Counter::new(0)),
        request: Some(request),
        before_check: Some(TaskRequestCheck {
            observed_at: "2020-01-01T12:00:02.3Z".into(),
            state: TaskRequestState::SameStatement,
        }),
        after_check: Some(TaskRequestCheck {
            observed_at: "2020-01-01T12:00:02.7Z".into(),
            state: TaskRequestState::SameStatement,
        }),
        statement_identity: Some(NativeIdentity::new("original-statement-handle")),
        plan_identity: None,
    }
}
fn result(
    fixture: &Fixture,
    tasks: Vec<TaskSpaceObservation>,
    state: culprit_model::coverage::SourceState,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ExportedRecord)>) {
    let roster = culprit_portable_roster::builtin_roster();
    let execution = NativeReadContext {
        target: fixture.source.target.clone(),
        partition: fixture.source.partition.clone(),
        database_writable: Some(true),
        observed_from: "2020-01-01T12:00:02Z".into(),
        observed_until: "2020-01-01T12:00:03Z".into(),
    };
    let mut coverage = StateSourceCoverage::observed(
        culprit_mssql::read_sources::activity::TASK_SPACE.id.into(),
        tasks.len() as u32,
        state != culprit_model::coverage::SourceState::Partial,
    );
    if state == culprit_model::coverage::SourceState::Unavailable {
        coverage = StateSourceCoverage::unavailable(
            culprit_mssql::read_sources::activity::TASK_SPACE.id.into(),
            culprit_model::error::ErrorCode::PermissionDenied,
            None,
        );
    }
    let source = CollectionDescription {
        target: fixture.source.target.clone(),
        partition: SourcePartition::Target,
        source: culprit_mssql::read_sources::activity::TASK_SPACE.id.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)),
                observed_from: execution.observed_from.clone(),
                observed_until: execution.observed_until.clone(),
                records: tasks.len() as u32,
                sources: vec![coverage],
            },
            SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors),
            fixture.focus.key().unwrap(),
            Box::new(execution),
        ),
    };
    let capture = capture("task-space-answer");
    let manifest = digest(b"task-space-answer-manifest");
    let rows = tasks
        .into_iter()
        .enumerate()
        .map(|(ordinal, task)| {
            let record = TelemetryRecord::Operational(crate::Observation::sample(
                task.source.clone(),
                task.key().unwrap(),
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TaskSpace(
                    Box::new(task),
                ))),
            ));
            let row = ExportedRecord::new_in(
                &source,
                &capture,
                record,
                crate::test_support::engine(&roster, &source.target.engine()),
            )
            .unwrap();
            let reference = DiagnosticEvidenceRef::from_export(&source, &manifest, &row, ordinal as u32).unwrap();
            (reference, row)
        })
        .collect();
    let capture = DiagnosticCaptureRef {
        capture,
        manifest_sha256: manifest.into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    (source, capture, rows)
}
#[test]
fn an_empty_native_result_cannot_be_relabelled_by_an_unrelated_focus_or_owner() {
    let fixture = fixture(false);
    let (source, _, _) = result(&fixture, Vec::new(), culprit_model::SourceState::Partial);
    let context = source.observation.execution_context().unwrap().clone();
    let coverage = StateSourceCoverage::observed(culprit_mssql::read_sources::activity::TASK_SPACE.id.into(), 0, false);
    let question = SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors);
    let bind = |native, context| fixture.focus.snapshot_description(native, context, coverage.clone());
    assert_eq!(bind(question, context.clone()).unwrap(), source);
    assert!(bind(SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile), context.clone()).is_err());
    let mut reversed = context.clone();
    reversed.observed_from = "2020-01-01T12:00:04Z".into();
    assert!(bind(question, reversed).is_err());
    let foreign = NativeReadContext {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "other",
            "owned.invalid",
            1433,
            None,
        )
        .into(),
        ..context
    };
    assert!(bind(question, foreign).is_err());
}

fn answer(
    fixture: &Fixture,
    tasks: Vec<TaskSpaceObservation>,
    state: culprit_model::coverage::SourceState,
) -> TemporaryResourceAnswer {
    let (source, capture, rows) = result(fixture, tasks, state);
    let rows = rows.iter().map(|(reference, row)| (reference, row)).collect::<Vec<_>>();
    let SourceReadAnswer::Mssql(MssqlAnswer::TemporaryResources(answer)) =
        fixture.focus.answer_from_originals(&fixture.source, &fixture.original, &source, &capture, &rows).unwrap()
    else {
        panic!("expected TemporaryResources")
    };
    *answer
}
fn contribution(
    answer: &TemporaryResourceAnswer,
    mechanism: TemporaryResourceMechanism,
) -> &TemporaryResourceContribution {
    answer.contributions.iter().find(|entry| entry.mechanism() == mechanism).unwrap()
}

#[test]
fn local_scope_uses_original_native_generation_without_inventing_global_history_identity() {
    let original = fixture(true);
    assert!(original.source.target.database().unwrap().incarnation.is_none());
    let context = original.source.snapshot_read_context().unwrap();
    assert!(!SourcePartition::Target.identifies_database(&context.target));
    assert!(original.execution.matches_context(&context));
    assert!(original.focus.matches_basis(&original.source, &original.original, &original.execution));
    assert!(DiagnosticFocus::SourceRead { focus: Box::new(original.focus) }.activity_participant().is_none());
    for defect in ["member", "epoch", "role"] {
        let mut changed = context.clone();
        match defect {
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut changed.partition else {
                    panic!()
                };
                member.native.id = "foreign".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition else { panic!() };
                *epoch = Some("new-native-generation".into());
            }
            "role" => changed.database_writable = None,
            _ => unreachable!(),
        }
        assert!(!original.execution.matches_context(&changed), "{defect}");
    }
}
#[test]
fn local_receipts_cannot_answer_a_question_owned_by_another_engine() {
    use culprit_mysql_knowledge::source_question::MysqlQuestion;
    use culprit_postgres_portable::capture::PostgresQuestion;

    let original = fixture(true);
    let context = original.source.snapshot_read_context().unwrap();
    let stored: SourceReadExecutionScope =
        serde_json::from_slice(&serde_json::to_vec(&original.execution).unwrap()).unwrap();
    assert_eq!(SourceReadExecutionScope::from_context(original.focus.question, &context).unwrap(), stored);
    assert!(stored.accepts_question(original.focus.question));
    for foreign in [
        SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
        SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext),
    ] {
        assert!(SourceReadExecutionScope::from_context(foreign, &context).is_err());
        assert!(!stored.accepts_question(foreign));
    }
}

#[test]
fn historical_unknown_or_changed_role_is_not_repaired_by_new_execution_authority() {
    let roster = culprit_portable_roster::builtin_roster();
    let original = fixture(true);
    let mut historical = original.source.clone();
    historical.observation = SourceObservation::plain_snapshot(historical.observation.snapshot().unwrap().clone());
    let before = historical.snapshot_read_context().unwrap();
    assert_eq!(before.database_writable, None);
    assert!(original.execution.matches_original_context(&before));
    let mut current = before.clone();
    current.database_writable = Some(false);
    let current = SourceReadExecutionScope::from_context(original.focus.question, &current).unwrap();
    assert!(current.matches_original_context(&before));
    let row = ExportedRecord::new_in(
        &historical,
        &original.original.capture,
        original.original.record.clone(),
        crate::test_support::engine(&roster, &historical.target.engine()),
    )
    .unwrap();
    let reference =
        DiagnosticEvidenceRef::from_export(&historical, &digest(b"unknown-role-original-manifest"), &row, 0).unwrap();
    let input = DiagnosticOriginalRow { reference: &reference, record: &row.record };
    let update =
        observe_diagnostic_original(&historical, &reference.capture_ref(), &[input], None, &[], "2020-01-01T12:00:01Z")
            .unwrap();
    let episode = &update.checkpoint.episodes[0];
    let focus = episode
        .source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors))
        .unwrap()
        .unwrap();
    assert!(matches!(
        episode.plan_source_read_for_execution(&focus, &historical, &row, &current).unwrap(),
        DiagnosticFocusPlan::Ready(_)
    ));
    assert_eq!(before.database_writable, None);
}
#[test]
fn several_native_contexts_coexist_without_spill_bad_estimate_or_exclusive_cause_credit() {
    let original = fixture(true);
    let answer = answer(&original, vec![task(0), task(1)], culprit_model::coverage::SourceState::Collected);
    assert!(answer.is_valid());
    for mechanism in [
        TemporaryResourceMechanism::UserAllocations,
        TemporaryResourceMechanism::InternalAllocations,
        TemporaryResourceMechanism::CleanupBoundary,
        TemporaryResourceMechanism::VersionProtection,
    ] {
        assert!(matches!(contribution(&answer, mechanism), TemporaryResourceContribution::Observed { .. }));
    }
    for mechanism in [
        TemporaryResourceMechanism::SpillOrEstimate,
        TemporaryResourceMechanism::VersionGeneration,
        TemporaryResourceMechanism::ConcurrentReservations,
        TemporaryResourceMechanism::DataCapacity,
        TemporaryResourceMechanism::LogCapacity,
        TemporaryResourceMechanism::AllocationLatch,
        TemporaryResourceMechanism::PhysicalIo,
    ] {
        assert_eq!(contribution(&answer, mechanism), &TemporaryResourceContribution::Unresolved { mechanism });
    }
    assert_eq!((answer.observed_tasks, answer.checked_task_context_count), (2, 2));
    assert_ne!(answer.basis_context.observed_until, answer.result_context.observed_from);
}
#[test]
fn a_saved_answer_is_from_a_database_in_the_role_that_the_original_knew() {
    let mut answer = answer(&fixture(true), vec![task(0)], culprit_model::coverage::SourceState::Collected);
    let writable = answer.result_context.database_writable.unwrap();
    for (role, valid) in [(Some(writable), true), (None, true), (Some(!writable), false)] {
        answer.basis_context.database_writable = role;
        assert_eq!(answer.is_valid(), valid, "{role:?}");
    }
}
#[test]
fn a_logged_boundary_alone_is_not_a_version_protector_or_memory_pressure_verdict() {
    let original = fixture(false);
    let answer = answer(&original, vec![task(0)], culprit_model::coverage::SourceState::Collected);
    assert!(matches!(
        contribution(&answer, TemporaryResourceMechanism::CleanupBoundary),
        TemporaryResourceContribution::Observed { observations: 1, .. }
    ));
    assert_eq!(
        contribution(&answer, TemporaryResourceMechanism::VersionProtection),
        &TemporaryResourceContribution::Unresolved { mechanism: TemporaryResourceMechanism::VersionProtection }
    );
    assert_eq!(answer.checked_task_context_count, 1);
}
#[test]
fn empty_partial_and_denied_reads_retain_boundary_context_without_negative_cause_or_recovery() {
    let original = fixture(true);
    for state in [
        culprit_model::coverage::SourceState::Empty,
        culprit_model::coverage::SourceState::Partial,
        culprit_model::coverage::SourceState::Unavailable,
    ] {
        let answer = answer(&original, vec![], state);
        assert_eq!(answer.source_state, state);
        assert_eq!(answer.observed_tasks, 0);
        assert_eq!(
            contribution(&answer, TemporaryResourceMechanism::InternalAllocations),
            &TemporaryResourceContribution::Unresolved { mechanism: TemporaryResourceMechanism::InternalAllocations }
        );
        assert_eq!(original.episode.lifecycle, DiagnosticLifecycle::Active);
    }
}
#[test]
fn recorded_session_refusals_withdraw_only_their_exact_generation_and_keep_allocations() {
    let original = fixture(true);
    for (different_generation, recorded_refusal, checked) in [(true, false, 2), (false, true, 0), (true, true, 1)] {
        let first = task(0);
        let mut second = task(1);
        let request = second.request.as_mut().unwrap();
        if different_generation {
            request.key.session.generation = "2020-01-01T07:05:00.1533333".into();
        }
        if recorded_refusal {
            request.session_context = Some(Box::new(ActivitySessionContext {
                lifecycle: SessionLifecycle::PoolResetPrelogin,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: None,
            }));
        }
        let answer = answer(&original, vec![first, second], culprit_model::coverage::SourceState::Collected);
        assert_eq!(answer.observed_tasks, 2);
        assert_eq!(answer.checked_task_context_count, checked);
        assert!(matches!(
            contribution(&answer, TemporaryResourceMechanism::UserAllocations),
            TemporaryResourceContribution::Observed { observations: 2, .. }
        ));
    }
}
#[test]
fn full_roster_validation_rejects_wrong_receipts_missing_rows_and_native_clock_or_owner_drift() {
    let original = fixture(true);
    for defect in ["ordinal", "reordered", "payload", "missing-row", "member", "epoch", "clock"] {
        let (mut source, capture, mut rows) =
            result(&original, vec![task(0), task(1)], culprit_model::coverage::SourceState::Collected);
        match defect {
            "ordinal" => rows[1].0.row_ordinal = 0,
            "reordered" => rows.swap(0, 1),
            "payload" => rows[0].0.payload_sha256 = digest(b"forged").into(),
            "missing-row" => {
                rows.pop();
            }
            "member" | "epoch" | "clock" => {
                let SourceObservation::Snapshot {
                    header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { execution, .. })),
                    ..
                } = &mut source.observation
                else {
                    panic!()
                };
                match defect {
                    "member" => {
                        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut execution.partition
                        else {
                            panic!()
                        };
                        member.native.id = "foreign".into();
                    }
                    "epoch" => {
                        let SourcePartition::InstanceLocal { epoch, .. } = &mut execution.partition else { panic!() };
                        *epoch = Some("replacement".into());
                    }
                    _ => execution.observed_from = "2020-01-01T11:59:59Z".into(),
                }
            }
            _ => unreachable!(),
        }
        let rows = rows.iter().map(|(reference, row)| (reference, row)).collect::<Vec<_>>();
        assert!(
            original
                .focus
                .answer_from_originals(&original.source, &original.original, &source, &capture, &rows)
                .is_err(),
            "{defect}"
        );
    }
}
#[test]
fn bounded_answer_keeps_full_native_population_counts_and_explicit_receipt_prefixes() {
    let original = fixture(true);
    let answer = answer(&original, (0..200).map(task).collect(), culprit_model::coverage::SourceState::Collected);
    assert_eq!((answer.observed_tasks, answer.checked_task_context_count), (200, 200));
    assert_eq!(answer.checked_task_contexts.len(), 8);
    assert!(
        matches!(contribution(&answer,TemporaryResourceMechanism::UserAllocations),TemporaryResourceContribution::Observed{observations:200,evidence,..} if evidence.len()==4)
    );
    assert!(serde_json::to_vec(&answer).unwrap().len() < 64 * 1024);
    assert_eq!(
        serde_json::from_value::<TemporaryResourceAnswer>(serde_json::to_value(&answer).unwrap()).unwrap(),
        answer
    );
}

#[test]
fn sparse_task_replay_requires_the_original_prefix_and_a_possible_count_after_the_cap() {
    let original = fixture(true);
    let tasks = (0..12)
        .map(|id| {
            let mut row = task(id);
            if id >= 10 {
                row.user_allocated_pages = Some(Counter::new(0));
            }
            row
        })
        .collect();
    let (source, capture, rows) = result(&original, tasks, culprit_model::coverage::SourceState::Collected);
    let rows = rows.iter().map(|(receipt, row)| (receipt, row)).collect::<Vec<_>>();
    let SourceReadAnswer::Mssql(MssqlAnswer::TemporaryResources(answer)) =
        original.focus.answer_from_originals(&original.source, &original.original, &source, &capture, &rows).unwrap()
    else {
        panic!("expected TemporaryResources")
    };
    let answer = *answer;
    let reopened = rows
        .iter()
        .map(|&(receipt, row)| (receipt, row.record.operational().unwrap().body.task_allocation().unwrap()))
        .collect::<Vec<_>>();
    let sparse = &reopened[1..];
    answer.verify_selection(12, false, sparse).unwrap();
    assert!(answer.verify_selection(12, true, sparse).is_err());
    assert_eq!(answer.checked_task_contexts.len(), 8);
    let mut skipped_peer = answer.clone();
    skipped_peer.checked_task_context_count -= 1;
    assert!(skipped_peer.is_valid());
    assert!(skipped_peer.verify_selection(12, false, sparse).is_err());

    // The omitted first position is already accounted for in the four saved receipts.
    // Positions 4 through 9 are positive and 10 through 11 are measured zeroes.
    for count in [9, 10, 11] {
        let mut changed = answer.clone();
        let allocation = changed
            .contributions
            .iter_mut()
            .find(|row| row.mechanism() == TemporaryResourceMechanism::UserAllocations)
            .unwrap();
        let TemporaryResourceContribution::Observed { observations, evidence, .. } = allocation else {
            panic!("expected positive allocation evidence")
        };
        assert_eq!((*observations, evidence.len()), (10, 4));
        *observations = count;
        if count == 10 {
            evidence[3] = reopened[4].0.clone();
        }
        assert!(changed.is_valid());
        assert!(changed.verify_selection(12, false, sparse).is_err());
    }
}

#[test]
fn a_saved_answer_cannot_be_rebound_to_another_database_or_engine_by_reusing_the_basis() {
    use crate::telemetry::SourceReadStage;

    let original = fixture(true);
    let valid = answer(&original, vec![task(0)], culprit_model::coverage::SourceState::Collected);
    let answer = SourceReadAnswer::Mssql(MssqlAnswer::TemporaryResources(Box::new(valid)));
    assert!(answer.matches_focus(&original.focus));

    let mut changed = original.focus;
    changed.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "other", "owned.invalid", 1433, None)
            .into();
    assert!(changed.is_valid());
    assert_eq!(&*changed.basis, answer.basis());
    assert!(!answer.matches_focus(&changed));
    let stage = SourceReadStage::new(changed.clone(), SourceReadStageState::Answered { answer: Box::new(answer) });
    assert!(!stage.is_valid());

    changed.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::POSTGRES, "sample", "owned.invalid", 5432, None)
            .into();
    assert!(!changed.is_valid());
}

#[test]
fn recorded_task_receipts_must_belong_to_the_observed_sql_server_population() {
    let original = fixture(true);
    let valid = answer(&original, vec![task(0), task(1)], culprit_model::coverage::SourceState::Collected);
    assert!(valid.is_valid());
    // A genuine task may support both the checked request and its allocation observations.
    let allocations = contribution(&valid, TemporaryResourceMechanism::UserAllocations).evidence();
    assert_eq!(allocations, valid.checked_task_contexts.as_slice());
    let mut substituted = valid.clone();
    substituted.checked_task_contexts[0].payload_sha256 = digest(b"other-task-payload").into();
    assert!(substituted.checked_task_contexts[0].is_valid());
    assert!(!substituted.is_valid());

    let mut unobserved = valid.clone();
    unobserved.checked_task_contexts[0].row_ordinal = valid.observed_tasks;
    assert!(!unobserved.is_valid());

    let mut mismatched = valid.clone();
    let allocation = mismatched
        .contributions
        .iter_mut()
        .find(|value| value.mechanism() == TemporaryResourceMechanism::UserAllocations)
        .unwrap();
    let TemporaryResourceContribution::Observed { evidence, .. } = allocation else { unreachable!() };
    evidence[0].row_ordinal = valid.observed_tasks;
    assert!(!mismatched.is_valid());

    let mut foreign = valid;
    for context in [&mut foreign.basis_context, &mut foreign.result_context] {
        let culprit_protocol::CollectionTarget::Database(target) = &mut context.target else { unreachable!() };
        target.engine = culprit_portable_roster::engine_ids::POSTGRES;
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut context.partition else {
            unreachable!()
        };
        member.engine = culprit_portable_roster::engine_ids::POSTGRES;
    }
    assert!(foreign.result_context.has_qualified_local_owner());
    assert!(!foreign.is_valid());
}

fn observed_boundary(
    seed: &Fixture,
    age: Option<&str>,
    at: &str,
    previous: Option<&DiagnosticCheckpoint>,
) -> (CollectionDescription, ExportedRecord, DiagnosticObservationUpdate) {
    let roster = culprit_portable_roster::builtin_roster();
    let mut source = seed.source.clone();
    let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::LocalResource { .. }), .. } =
        &mut source.observation
    else {
        panic!()
    };
    snapshot.observed_from = at.into();
    snapshot.observed_until = at.into();
    let mut record = seed.original.record.clone();
    let TelemetryRecord::Operational(crate::Observation {
        body:
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCleanupHorizon(
                horizon,
            ))),
        ..
    }) = &mut record
    else {
        panic!()
    };
    horizon.oldest_confirmed.as_mut().unwrap().age_seconds = age.and_then(Counter::from_native_decimal);
    let mut capture = seed.original.capture.clone();
    capture.observation_id = format!("cleanup-age-{}", age.unwrap_or("unknown"));
    let row = ExportedRecord::new_in(
        &source,
        &capture,
        record,
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    let reference = boundary_reference(&source, &row);
    let update = observe_diagnostic_original(
        &source,
        &reference.capture_ref(),
        &[DiagnosticOriginalRow { reference: &reference, record: &row.record }],
        previous,
        &[],
        at,
    )
    .unwrap();
    (source, row, update)
}

fn boundary_reference(source: &CollectionDescription, row: &ExportedRecord) -> DiagnosticEvidenceRef {
    DiagnosticEvidenceRef::from_export(source, &digest(row.capture.observation_id.as_bytes()), row, 0).unwrap()
}

#[test]
fn cleanup_question_requires_the_existing_attention_age_on_the_exact_authenticated_boundary() {
    let seed = fixture(true);
    let question = SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors);
    let (_, _, opened) = observed_boundary(&seed, Some("1801"), "2020-01-01T12:00:01Z", None);
    let asked = opened.checkpoint.episodes[0].source_read_focus(question).unwrap().unwrap();
    for (age, expected) in
        [(None, false), (Some("0"), false), (Some("1799"), false), (Some("1800"), true), (Some("3600"), true)]
    {
        let (source, row, update) = observed_boundary(&seed, age, "2020-01-01T12:00:01Z", None);
        let basis = boundary_reference(&source, &row);
        // The same question about this observation. Only its age may decide whether it's refused.
        let focus = SourceReadFocus { basis: Box::new(basis), ..asked.clone() };
        let nominated: Vec<_> =
            update.checkpoint.episodes.iter().map(|episode| episode.source_read_focus(question).unwrap()).collect();
        assert_eq!(nominated, Vec::from_iter(expected.then(|| Some(focus.clone()))), "{age:?}");
        assert_eq!(focus.matches_original(&source, &row), expected, "{age:?}");
        assert_eq!(focus.matches_basis(&source, &row, &seed.execution), expected, "{age:?}");
        if expected {
            let mut foreign = focus.clone();
            let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCleanupBoundary { transaction, .. }) =
                &mut foreign.prerequisite
            else {
                panic!()
            };
            transaction.generation = "2020-01-01T11:00:01.003".into();
            assert!(!foreign.matches_original(&source, &row));
        }
    }
}

#[test]
fn replay_cannot_introduce_a_cleanup_read_after_the_adverse_boundary_has_advanced() {
    let seed = fixture(true);
    let (_, _, earlier) = observed_boundary(&seed, Some("1830"), "2020-01-01T12:30:01Z", None);
    let (_, _, later) = observed_boundary(&seed, Some("3600"), "2020-01-01T13:00:01Z", Some(&earlier.checkpoint));
    let before = &earlier.checkpoint.episodes[0];
    let current = &later.checkpoint.episodes[0];
    let question = SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors);
    let stale = before.source_read_focus(question).unwrap().unwrap();
    let fresh = current.source_read_focus(question).unwrap().unwrap();
    assert_ne!(stale.basis, fresh.basis);
    assert!(!current.source_read_needs_admission(&stale).unwrap());
    assert!(current.enroll_source_read(stale.clone()).is_err());
    let admitted = current.enroll_source_read(fresh).unwrap();
    assert!(current.accepts_source_read_transition(&admitted));

    // The question and each episode are genuine. Only the predecessor tells us which read was already enrolled.
    let mut rebound = current.clone();
    rebound.source_reads = before.enroll_source_read(stale).unwrap().into_history().source_reads;
    assert!(rebound.is_valid());
    assert!(!current.accepts_source_read_transition(&rebound));
    assert!(DiagnosticRevision::between(Some(current), rebound, "2020-01-01T13:00:02Z").is_err());
}

#[test]
fn a_boundary_first_seen_young_pins_its_first_adverse_original_without_rebinding_later() {
    let seed = fixture(true);
    let (_, _, young) = observed_boundary(&seed, Some("30"), "2020-01-01T12:00:01Z", None);
    let (source, row, adverse) =
        observed_boundary(&seed, Some("1830"), "2020-01-01T12:30:01Z", Some(&young.checkpoint));
    assert!(young.checkpoint.episodes.is_empty(), "a transaction of half a minute is no incident");
    let episode = &adverse.checkpoint.episodes[0];
    assert_eq!(episode.first, boundary_reference(&source, &row));
    let focus = episode
        .source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors))
        .unwrap()
        .unwrap();
    assert_eq!(*focus.basis, episode.first);
    assert!(focus.matches_original(&source, &row));
    let enrolled = episode.enroll_source_read(focus.clone()).unwrap();
    let mut checkpoint = adverse.checkpoint;
    checkpoint.episodes[0] = enrolled;
    let (_, _, later) = observed_boundary(&seed, Some("3600"), "2020-01-01T13:00:01Z", Some(&checkpoint));
    let retained = &later.checkpoint.episodes[0];
    assert_ne!(retained.latest, *focus.basis);
    assert_eq!(
        retained
            .source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors))
            .unwrap()
            .unwrap(),
        focus
    );
    assert_eq!(retained.first, *focus.basis);
    let deferred = retained
        .transition_source_read(
            &focus,
            SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::CostUnqualified },
        )
        .unwrap();
    assert!(
        DiagnosticRevision::between(Some(&checkpoint.episodes[0]), deferred, "2020-01-01T13:00:02Z").unwrap().is_some(),
        "an original receipt and its legal source-stage transition may advance in the same revision"
    );
}

#[test]
fn local_resource_headers_match_only_their_exact_bounded_snapshot_request() {
    let original = fixture(true);
    let mut request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Cleanup),
        budget: CollectionBudget::default(),
    };
    assert!(original.source.matches_request(&request).is_ok());
    request.selection =
        CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)));
    assert!(original.source.matches_request(&request).is_err());
    request.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Cleanup);
    request.budget.max_snapshot_rows = 0;
    assert!(original.source.matches_request(&request).is_err());
    request.budget = CollectionBudget::default();
    request.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Operational);
    let mut foreign = original.source;
    let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::LocalResource { .. }), .. } =
        &mut foreign.observation
    else {
        panic!()
    };
    snapshot.dataset = SnapshotDataset::Operational;
    assert!(foreign.matches_request(&request).is_ok(), "the counters of a database say whether it is writable");
    request.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Settings);
    let SourceObservation::Snapshot { snapshot, .. } = &mut foreign.observation else { panic!() };
    snapshot.dataset = SnapshotDataset::Settings;
    assert!(
        foreign.matches_request(&request).is_err(),
        "a local role header cannot qualify an unrelated source family"
    );
}

#[test]
fn qualified_recovery_stops_only_unadmitted_live_questions_and_keeps_admitted_work_owed() {
    let original = fixture(true);
    let pending = original.episode.enroll_source_read(original.focus.clone()).unwrap();
    let question = DiagnosticFocus::SourceRead { focus: Box::new(original.focus.clone()) };
    let mut resolved = pending.clone();
    resolved.lifecycle = DiagnosticLifecycle::Resolved;
    assert!(resolved.recover_source_read_stages().is_err(), "a lifecycle label has no recovery proof");
    resolved.recovery = Some(DiagnosticRecoveryProof::CompleteScope {
        capture: crate::test_support::captures::empty_inventory_after(&original.focus.basis),
    });
    assert!(resolved.is_valid());
    assert!(!resolved.needs_question(&question));
    assert!(!resolved.has_owed_question());
    let recovered = resolved.recover_source_read_stages().unwrap();
    assert_eq!(recovered.source_reads.get(original.focus.question).unwrap().state, SourceReadStageState::Recovered);
    assert!(recovered.transition_source_read(&original.focus, SourceReadStageState::Collecting).is_err());

    let mut admitted = pending.transition_source_read(&original.focus, SourceReadStageState::Collecting).unwrap();
    admitted.lifecycle = DiagnosticLifecycle::Resolved;
    admitted.recovery = resolved.recovery.clone();
    assert!(admitted.is_valid());
    assert!(admitted.needs_question(&question));
    assert!(admitted.has_owed_question());
    assert_eq!(admitted.recover_source_read_stages().unwrap().source_reads, admitted.source_reads);
    assert!(matches!(
        admitted
            .plan_source_read_for_execution(&original.focus, &original.source, &original.original, &original.execution)
            .unwrap(),
        DiagnosticFocusPlan::NotRequired
    ));
}

#[test]
fn a_resolved_episode_cannot_start_a_live_read_while_its_recovery_update_is_pending() {
    let original = fixture(true);
    let focus = &original.focus;
    let pending = original.episode.enroll_source_read(focus.clone()).unwrap();
    let recovery = DiagnosticRecoveryProof::CompleteScope {
        capture: crate::test_support::captures::empty_inventory_after(&focus.basis),
    };
    for state in [
        SourceReadStageState::Pending,
        SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::CostUnqualified },
    ] {
        let active = pending.transition_source_read(focus, state).unwrap();
        let mut admitted = active.transition_source_read(focus, SourceReadStageState::Collecting).unwrap();
        let mut resolved = active.clone();
        for episode in [&mut resolved, &mut admitted] {
            episode.lifecycle = DiagnosticLifecycle::Resolved;
            episode.recovery = Some(recovery.clone());
            assert!(episode.is_valid());
        }
        // Already admitted reads still own a result, even if recovery arrives first.
        assert!(admitted.has_owed_question());
        assert_eq!(admitted.transition_source_read(focus, SourceReadStageState::Collecting).unwrap(), admitted);
        assert!(
            admitted
                .transition_source_read(
                    focus,
                    SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::Unsupported }
                )
                .is_ok()
        );
        assert!(!resolved.has_owed_question());
        assert!(!resolved.source_read_needs_admission(focus).unwrap());
        assert!(matches!(
            resolved.plan_source_read_focus(focus, &original.source, &original.original).unwrap(),
            DiagnosticFocusPlan::NotRequired
        ));
        assert!(resolved.accepts_source_read_transition(&resolved.recover_source_read_stages().unwrap()));
        assert!(resolved.transition_source_read(focus, SourceReadStageState::Collecting).is_err());
        assert!(!resolved.accepts_source_read_transition(&admitted));
    }
}

/// Every capture can say where and when it ran, whatever its rows are about. So the row itself has to be of the kind that
/// the question starts from.
#[test]
fn a_question_never_starts_from_a_row_of_another_kind() {
    let f = fixture(true);
    let (tasks, _, rows) = result(&f, vec![task(0)], culprit_model::SourceState::Collected);
    let (task, row) = &rows[0];
    let boundary = (&f.source, f.focus.basis.as_ref(), &f.original);
    for (proof, (source, basis, original), fits) in [
        (f.focus.prerequisite.clone(), boundary, true),
        (f.focus.prerequisite.clone(), (&tasks, task, row), false),
        (SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedWorkerQueue), boundary, false),
        (SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedWorkerQueue), (&tasks, task, row), false),
    ] {
        let focus = SourceReadFocus {
            basis: Box::new(basis.clone()),
            target: source.target.clone(),
            question: SourceReadQuestion::asked(&proof),
            prerequisite: proof,
        };
        // Nothing but the kind of the row speaks against it.
        assert!(focus.is_valid());
        basis.validate_export(source, original).unwrap();
        let execution =
            SourceReadExecutionScope::from_context(focus.question, &source.source_read_context().unwrap()).unwrap();
        assert_eq!(focus.matches_basis(source, original, &execution), fits, "{:?} from {:?}", focus.question, basis);
    }
}
