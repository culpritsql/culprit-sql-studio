use super::*;
use crate::capture_fixtures::readable_secondary_recovery::ReadableSecondaryCase as Case;
use crate::capture_fixtures::readable_secondary_recovery::readable_secondary_answer;
use crate::capture_fixtures::readable_secondary_recovery::readable_secondary_original;
use crate::capture_fixtures::readable_secondary_recovery::readable_secondary_result;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::{
    coverage::StateSourceCoverage, derived_diagnosis::DerivedAttributionStatus, identity::NativeIdentity, t,
};
use culprit_postgres_knowledge::secondary_recovery::{PostgresRecoveryConflictKind, RecoveryConflictChange};
use culprit_protocol::{
    ActivityCondition, DiagnosticLifecycle, SourcePartition, collector_fleet::ActivityPolicy, own_rows::Lends,
};

async fn scenario(case: Case, sequence: u64) -> (EvidenceCapture, EvidenceCapture, DiagnosticEpisode) {
    let input = readable_secondary_original(case.engine());
    let basis = retained(input.source, vec![input.row.record], sequence).await;
    let original = basis.verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    let TelemetryRecord::Activity(actor) = &basis.records()[0].row().record else { panic!() };
    let update = observe_diagnostic_activity(
        basis.source(),
        original.original(),
        &[DiagnosticActivityRow { reference: &reference, observation: actor }],
        Some(&a_second_earlier(basis.source(), original.original())),
        &ActivityPolicy::default(),
        "2020-01-01T12:00:01Z",
    )
    .unwrap();
    let episode = update
        .checkpoint
        .episodes
        .iter()
        .find(|episode| {
            matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
        })
        .unwrap()
        .clone();
    let focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::ReadableSecondaryRecovery,
        &episode,
        basis.source(),
        &reference,
        basis.records()[0].row(),
    )
    .unwrap()
    .unwrap();
    let execution =
        SourceReadExecutionScope::from_context(focus.question, &basis.source().source_read_context().unwrap()).unwrap();
    let (source, rows) = readable_secondary_result(&focus, &execution, case);
    let result = retained(source, rows, sequence + 1).await;
    let current = result.verified_original().unwrap();
    let references = (0..result.records().len()).map(|i| current.reference(i).unwrap()).collect::<Vec<_>>();
    let rows =
        references.iter().zip(result.records()).map(|(reference, row)| (reference, row.row())).collect::<Vec<_>>();
    let answer = focus
        .answer_from_originals(basis.source(), basis.records()[0].row(), result.source(), current.original(), &rows)
        .unwrap();
    assert!(matches!(answer, SourceReadAnswer::ReadableSecondaryRecovery(_)));
    let episode = episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Answered { answer: Box::new(answer) })
        .unwrap();
    (basis, result, episode)
}
#[tokio::test]
async fn native_relation_and_redo_edges_retain_session_ownership_without_acquiring_sql_or_global_namespace() {
    for (index, case) in [Case::PostgresRelation, Case::MssqlRedo].into_iter().enumerate() {
        let (basis, result, episode) = scenario(case, 950_000 + index as u64 * 10).await;
        assert!(basis.source().target.database().unwrap().incarnation.is_none());
        let revisions = history(episode, 950_002 + index as u64 * 10).await;
        let output = project(&[&revisions, &basis, &result], vec![]).unwrap();
        let [incident] = output.incidents.as_slice() else { panic!() };
        // The original request is slow itself, and it holds up the recovery.
        let owner = incident.only(Role::Holder);
        assert!(owner.is(Role::Affected));
        assert!(incident.blames_no_statement(), "current SQL is not the acquiring statement");
        let point = result.verified_original().unwrap().reference(0).unwrap();
        let focus = basis.verified_original().unwrap().reference(0).unwrap();
        assert!([&point, &focus].iter().all(|cited| owner.receipts().any(|receipt| receipt == *cited)));
        let mut moved = incident.clone();
        let reader = moved.case.participants.entries.iter_mut().find(|entry| entry.is(Role::Holder)).unwrap();
        let Some(DerivedActor::Activity(key)) = &mut reader.actor else { panic!("the observed reader") };
        key.session.generation.push('1');
        let moved = serde_json::to_value(moved).unwrap();
        assert!(serde_json::from_value::<DerivedIncident>(moved).is_err(), "{case:?} moved to an unrelated generation");
        assert!(!incident.claimed().is_empty());
        assert!(!incident.developer_action.is_empty());
        assert!(!incident.verification.is_empty());
        assert!(output.findings.is_empty(), "a selected recovery context does not establish a general health finding");
    }
}
#[tokio::test]
async fn aggregate_conflicts_snapshot_wait_empty_limited_ended_and_reused_points_never_name_a_reader_as_holder() {
    for (index, case) in [
        Case::PostgresSnapshotWait,
        Case::PostgresNoStartup,
        Case::PostgresPendingOnly,
        Case::PostgresLimited,
        Case::PostgresEnded,
        Case::PostgresReusedReader,
        Case::MssqlOtherBlocker,
        Case::MssqlOtherWait,
        Case::MssqlEnded,
        Case::MssqlLimited,
        Case::MssqlNoRedo,
        Case::MssqlNoSecondary,
        Case::Unavailable,
    ]
    .into_iter()
    .enumerate()
    {
        let (basis, result, episode) = scenario(case, 951_000 + index as u64 * 10).await;
        let revisions = history(episode, 951_002 + index as u64 * 10).await;
        let output = project(&[&revisions, &basis, &result], vec![]).unwrap();
        let [incident] = output.incidents.as_slice() else { panic!() };
        assert!(incident.with(Role::Holder).is_empty(), "{case:?}");
        assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished, "{case:?}");
        assert_eq!(incident.with(Role::Affected).len(), 1);
        assert!(!incident.claimed().is_empty());
    }
}
#[test]
fn exact_reset_counter_windows_keep_zero_large_values_and_every_comparability_gap_explicit() {
    for case in [
        Case::PostgresRelation,
        Case::PostgresZero,
        Case::PostgresNeverReset,
        Case::PostgresResetChanged,
        Case::PostgresCounterDecreased,
        Case::PostgresUnknownStatsMode,
    ] {
        let (answer, point) = readable_secondary_answer(case);
        let point = point.unwrap();
        let report = culprit_core::analysis::readable_secondary_recovery::explain(&answer, Some(&point)).unwrap();
        let changes: Vec<&RecoveryConflictChange> =
            report.conflict_changes.iter().map(|change| change.lend().unwrap()).collect();
        assert_eq!(changes.len(), PostgresRecoveryConflictKind::ALL.len());
        match case {
            Case::PostgresRelation=>assert!(changes.iter().all(|change|matches!(change,RecoveryConflictChange::Observed{before,after,change,..} if before=="9007199254740993"&&after=="9007199254740994"&&change=="1"))),
            Case::PostgresNeverReset => {
                assert!(changes.iter().all(|change| matches!(
                    change, RecoveryConflictChange::Observed { reset_at: None, change, .. } if change == "1"
                )));
                let said: Vec<_> = report.limitations.iter().map(|text| text.as_str()).collect();
                let never = said.iter().filter(|text| text.ends_with("Nobody has ever reset this counter."));
                assert_eq!(never.count(), changes.len(), "{said:?}");
            }
            Case::PostgresZero=>assert!(changes.iter().all(|change|matches!(change,RecoveryConflictChange::Observed{change,..}if change=="0"))),
            _=>assert!(changes.iter().all(|change|matches!(change,RecoveryConflictChange::Unavailable{..}))),
        }
        let mut foreign = point.clone();
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::ReadableSecondaryRecovery(inner),
        )) = &mut foreign.body
        else {
            panic!()
        };
        let SourcePartition::InstanceLocal { epoch, .. } = &mut inner.context.partition else { panic!() };
        *epoch = Some("other-native-member-process".into());
        assert!(culprit_core::analysis::readable_secondary_recovery::explain(&answer, Some(&foreign)).is_err());
    }
}
#[tokio::test]
async fn public_projection_withholds_native_authority_and_only_paid_exact_eof_recovery_restores_it() {
    for (index, case) in [Case::PostgresRelation, Case::MssqlRedo].into_iter().enumerate() {
        let (source, records) = crate::capture_fixtures::readable_secondary_recovery::readable_secondary_evidence(case);
        let fixture = Fixture::with_sequence(source, records, 952_000 + index as u64 * 10).await;
        let projection = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(!projection.is_read_complete());
        assert!(projection.gaps().iter().all(|gap| matches!(
            gap.reason,
            EvidenceGapReason::DetailInRecovery | EvidenceGapReason::NativeRepresentationRequired
        )));
        let opens = fixture.recovery_object_reads();
        let short = fixture
            .try_read_families_with_recovery(
                &[EvidenceFamily::OperationalSamples],
                RecoveryPayloadBudget { max_bytes: 1, ..Default::default() },
            )
            .await;
        assert!(short.is_err());
        assert_eq!(fixture.recovery_object_reads(), opens);
        let full = fixture
            .read_families_with_recovery(&[EvidenceFamily::OperationalSamples], RecoveryPayloadBudget::default())
            .await;
        assert!(full.is_read_complete());
        assert_eq!(full.records().len(), 1);
        assert!(fixture.recovery_object_reads() > opens);
    }
}

#[tokio::test]
async fn reopened_recovery_points_cannot_be_omitted_when_the_basis_expires() {
    for (index, case) in [Case::PostgresRelation, Case::MssqlRedo].into_iter().enumerate() {
        let (_, result, saved) = scenario(case, 963_040 + index as u64 * 10).await;
        assert_reopened_response(saved, &result, |answer| {
            {
                let SourceReadAnswer::ReadableSecondaryRecovery(recovery) = answer else { panic!() };
                assert_eq!(recovery.source_state, SourceState::Partial);
                recovery.observation.take().unwrap();
            }
            assert!(answer.is_valid());
        });
    }
}

#[tokio::test]
async fn a_detached_secondary_answer_cannot_reassign_the_only_point_to_a_later_ordinal() {
    use culprit_core::telemetry::SourceReadStages;

    for (index, case) in [Case::PostgresRelation, Case::MssqlRedo].into_iter().enumerate() {
        let (_, _, episode) = scenario(case, 963_060 + index as u64 * 10).await;
        let mut stage = episode.source_reads.get(SourceReadQuestion::ReadableSecondaryRecovery).unwrap().clone();
        assert!(stage.is_valid());
        {
            let SourceReadStageState::Answered { answer } = &mut stage.state else { panic!("expected an answer") };
            {
                let SourceReadAnswer::ReadableSecondaryRecovery(recovery) = answer.as_mut() else {
                    panic!("expected secondary evidence")
                };
                let point = recovery.observation.as_mut().unwrap();
                assert_eq!(point.row_ordinal, 0);
                point.row_ordinal = 1;
                assert!(point.belongs_to(&recovery.result));
            }
            assert!(!answer.is_valid(), "{case:?} recovery is a singleton");
        }
        assert!(!stage.is_valid());
        let wire = serde_json::to_vec(&[stage]).unwrap();
        assert!(serde_json::from_slice::<SourceReadStages>(&wire).is_err());
    }
}

#[tokio::test]
async fn restored_secondary_answers_cannot_replace_the_readers_process_or_original_clock() {
    use culprit_core::telemetry::SourceReadStages;

    for (index, case) in [Case::PostgresRelation, Case::MssqlRedo].into_iter().enumerate() {
        let (_, _, episode) = scenario(case, 963_000 + index as u64 * 10).await;
        let original = episode.source_reads.get(SourceReadQuestion::ReadableSecondaryRecovery).unwrap();
        assert!(original.is_valid());
        for change in ["process", "clock"] {
            let mut stored = original.clone();
            {
                let SourceReadStageState::Answered { answer } = &mut stored.state else { panic!("expected an answer") };
                {
                    let SourceReadAnswer::ReadableSecondaryRecovery(recovery) = answer.as_mut() else {
                        panic!("expected secondary evidence")
                    };
                    match change {
                        "process" => {
                            // Both endpoints still agree with each other, but no longer with the authenticated request.
                            for context in [&mut recovery.basis_context, &mut recovery.result_context] {
                                let SourcePartition::InstanceLocal { epoch, .. } = &mut context.partition else {
                                    panic!()
                                };
                                *epoch = Some("different-generation".into());
                            }
                        }
                        "clock" => {
                            recovery.basis_context.observed_from = "1999-01-01T10:00:00Z".into();
                            recovery.basis_context.observed_until = "1999-01-01T10:00:01Z".into();
                        }
                        _ => unreachable!(),
                    }
                }
                assert!(answer.is_valid(), "the two endpoints alone agree");
            }
            assert!(!stored.is_valid(), "{case:?} {change}");
            let serialized = serde_json::to_vec(&[stored]).unwrap();
            assert!(serde_json::from_slice::<SourceReadStages>(&serialized).is_err());
        }
    }
}

#[tokio::test]
async fn topology_failover_writable_promotion_and_member_mismatch_refuse_mixed_role_join_and_preserve_resolved_history()
{
    for (idx, case) in [Case::PostgresRelation, Case::MssqlRedo].into_iter().enumerate() {
        let seq = 953_000 + idx as u64 * 20;
        let (basis, result, episode) = scenario(case, seq).await;
        let focus = episode.source_reads.iter().next().unwrap().focus.clone();

        // Writable promotion / member-epoch failover on result must be refused by ReadableSecondaryRecoveryAnswer.
        let mut promoted_src = result.source().clone();
        if let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } =
            &mut promoted_src.observation
        {
            header.execution.database_writable = Some(true);
        }
        let cur = result.verified_original().unwrap();
        let cur_ref = cur.reference(0).unwrap();
        assert!(
            focus
                .answer_from_originals(
                    basis.source(),
                    basis.records()[0].row(),
                    &promoted_src,
                    cur.original(),
                    &[(&cur_ref, result.records()[0].row())],
                )
                .is_err(),
            "writable promotion cannot attach primary evidence to a readable-secondary episode"
        );

        let mut failover_src = result.source().clone();
        if let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } =
            &mut failover_src.observation
            && let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut header.execution.partition
        {
            member.native = NativeIdentity::new("promoted-other-replica");
        }
        assert!(
            focus
                .answer_from_originals(
                    basis.source(),
                    basis.records()[0].row(),
                    &failover_src,
                    cur.original(),
                    &[(&cur_ref, result.records()[0].row())],
                )
                .is_err(),
            "replica failover member change cannot satisfy the original secondary scope"
        );

        // CompleteScope recovery on the same secondary member resolves the incident while retaining the native culprit.
        let mut empty_src = basis.source().clone();
        let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut empty_src.observation
        else {
            panic!()
        };
        frame.at = "2020-01-01T12:05:00Z".into();
        frame.observed_from = frame.at.clone();
        frame.observed_until = frame.at.clone();
        frame.native_rows = 0;
        frame.observations = 0;
        frame.coverage = StateSourceCoverage::collected(empty_src.source.clone(), 0);
        let empty = retained(empty_src, vec![], seq + 3).await;
        let prev = DiagnosticCheckpoint {
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            target: episode.scope.target.clone(),
            input: episode.latest.capture_ref(),
            watches: Default::default(),
            ended: vec![],
            recorded: vec![],
            episodes: vec![episode.clone()],
        };
        let update = observe_diagnostic_activity(
            empty.source(),
            empty.verified_original().unwrap().original(),
            &[],
            Some(&prev),
            &ActivityPolicy::default(),
            "2020-01-01T12:05:01Z",
        )
        .unwrap();
        let recovered = update.revisions.into_iter().find(|r| r.episode.id == episode.id).unwrap();
        assert_eq!(recovered.episode.lifecycle, DiagnosticLifecycle::Resolved);
        let active_hist = history(episode, seq + 4).await;
        let resolved_hist = history_revision(recovered, seq + 5).await;
        let out = project_at(&[&resolved_hist, &active_hist, &basis, &result, &empty], vec![], "2020-01-01T12:06:00Z")
            .unwrap();
        out.validate().unwrap();
        let [incident] = out.incidents.as_slice() else { panic!() };
        assert_eq!(incident.entry.lifecycle, DiagnosticLifecycle::Resolved);
        assert_eq!(incident.case.status, DerivedAttributionStatus::ActorOnly);
        assert_eq!(incident.with(Role::Holder).len(), 1);
        assert!(incident.blames_no_statement());
    }
}

#[tokio::test]
async fn long_running_secondary_load_without_startup_or_redo_wait_keeps_the_reader_as_context() {
    for (idx, case) in [Case::PostgresNoStartup, Case::MssqlNoRedo].into_iter().enumerate() {
        let seq = 953_100 + idx as u64 * 10;
        let (basis, result, episode) = scenario(case, seq).await;
        let revisions = history(episode, seq + 2).await;
        let output = project(&[&revisions, &basis, &result], vec![]).unwrap();
        output.validate().unwrap();
        let [incident] = output.incidents.as_slice() else { panic!() };
        assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished);
        assert!(incident.only(Role::Context).sql().is_some());
        assert!(incident.entry.reasons.iter().any(|text| text.as_str() == t!("view.secondary_recovery.limit.owner")));
    }
}

/// SQL Server's poll can't tell a secondary from another database that takes no writes. The answer can, and then nobody has to
/// look for a replay that is behind.
#[tokio::test]
async fn an_incident_in_a_read_only_database_says_that_it_is_in_no_availability_group() {
    for (case, sequence, is_no_secondary) in
        [(Case::MssqlNoSecondary, 953_200, true), (Case::Unavailable, 953_210, false)]
    {
        let (basis, result, episode) = scenario(case, sequence).await;
        let revisions = history(episode, sequence + 2).await;
        let output = project(&[&revisions, &basis, &result], vec![]).unwrap();
        output.validate().unwrap();
        let [incident] = output.incidents.as_slice() else { panic!() };
        let says = |text: String| incident.entry.reasons.iter().any(|reason| reason.as_str() == text);
        assert_eq!(says(t!("view.secondary_recovery.in_no_group")), is_no_secondary, "{:?}", incident.entry.reasons);
        assert_eq!(says(t!("view.secondary_recovery.unavailable")), !is_no_secondary);
        assert!(incident.with(Role::Holder).is_empty());
    }
}
