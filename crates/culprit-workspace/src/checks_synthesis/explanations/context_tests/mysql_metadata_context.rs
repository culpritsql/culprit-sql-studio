use super::*;
use crate::capture_fixtures::mysql_metadata_context::MetadataLockContextCase as Case;
use crate::capture_fixtures::mysql_metadata_context::metadata_lock_original;
use crate::capture_fixtures::mysql_metadata_context::{metadata_lock_context_evidence, metadata_lock_context_result};
use culprit_model::derived_diagnosis::DerivedAttributionStatus;
use culprit_mysql_knowledge::source_question::{MetadataLockContextAnswer, MysqlAnswer, MysqlQuestion};
#[cfg(feature = "collector")]
use culprit_protocol::CollectionStatus;
use culprit_protocol::{
    SourcePartition,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
#[test]
fn an_empty_metadata_ticket_result_cannot_change_the_selected_source() {
    let input = metadata_lock_original();
    let (mut source, rows) = metadata_lock_context_result(&input.focus, &input.execution, Case::EndedRequest);
    assert!(rows.is_empty());
    assert!(source.partition_is_consistent());
    assert!(source.observation.covers_request());
    source.source = input.source.source;
    assert!(!source.partition_is_consistent());
    let culprit_core::telemetry::SourceObservation::Activity { snapshot, .. } = &mut source.observation else {
        unreachable!()
    };
    snapshot.coverage.source = source.source.clone();
    assert!(!source.observation.covers_request());
    assert!(!source.partition_is_consistent());
}

/// A session without a ticket for the table, and in front of nobody who has one, isn't part of this queue. It refuses the
/// whole read, also when every count includes it.
#[test]
fn a_stranger_in_the_frame_refuses_the_queue() {
    use culprit_core::telemetry::{
        ActivityFrameEvidence, ActivityFrameRow, ActivityObservation, CollectionDescription, SourceObservation,
    };
    let (mut source, records) = metadata_lock_context_evidence(Case::Mysql);
    let mut rows = records
        .into_iter()
        .map(|record| match record {
            TelemetryRecord::Activity(row) => *row,
            _ => panic!("the read of a metadata lock records sessions"),
        })
        .collect::<Vec<_>>();
    fn queue(
        source: &CollectionDescription,
        rows: &[ActivityObservation],
    ) -> culprit_model::Result<culprit_core::blocking::MetadataQueueEvidence> {
        let rows = rows.iter().map(|observation| ActivityFrameRow { observation, reference: None }).collect::<Vec<_>>();
        culprit_core::blocking::metadata_queue(&ActivityFrameEvidence::new(source, &rows, true).unwrap())
    }
    assert_eq!(queue(&source, &rows).unwrap().candidates.len(), 1);
    let mut stranger = rows[2].clone();
    stranger.key.session.id = "704".into();
    let SourceObservation::Activity { snapshot, scope: Some(scope), .. } = &mut source.observation else {
        panic!("the read of a metadata lock saves its scope")
    };
    let culprit_core::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::MetadataLockContextScope(
        context,
    )) = scope
    else {
        panic!("the scope of a metadata lock read")
    };
    context.cohort.push(stranger.key.clone());
    rows.push(stranger);
    (snapshot.native_rows, snapshot.observations) = (4, 4);
    snapshot.coverage = culprit_model::coverage::StateSourceCoverage::observed(source.source.clone(), 4, false);
    assert!(source.partition_is_consistent());
    let refused = queue(&source, &rows).unwrap_err();
    assert_eq!(refused.message, culprit_model::error_detail::CollectionStop::InvalidPage.error().message);
}

async fn scenario(
    case: Case,
    sequence: u64,
) -> (EvidenceCapture, EvidenceCapture, DiagnosticEpisode, MetadataLockContextAnswer) {
    let input = metadata_lock_original();
    let basis = retained(input.source, vec![input.original.record], sequence).await;
    let original = basis.verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    let TelemetryRecord::Activity(actor) = &basis.records()[0].row().record else { panic!() };
    let update = observe_diagnostic_activity(
        basis.source(),
        original.original(),
        &[DiagnosticActivityRow { reference: &reference, observation: actor }],
        None,
        &ActivityPolicy::default(),
        "2020-01-01T12:00:01Z",
    )
    .unwrap();
    let episode = update
        .checkpoint
        .episodes
        .into_iter()
        .find(|episode| matches!(episode.signal, DiagnosticSignal::LockWait { .. }))
        .unwrap();
    let focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext),
        &episode,
        basis.source(),
        &reference,
        basis.records()[0].row(),
    )
    .unwrap()
    .unwrap();
    let execution =
        SourceReadExecutionScope::from_context(focus.question, &focus.original_context(basis.source()).unwrap())
            .unwrap();
    let (source, rows) = metadata_lock_context_result(&focus, &execution, case);
    let result = retained(source, rows, sequence + 1).await;
    let retained = result.verified_original().unwrap();
    let refs = (0..result.records().len()).map(|i| retained.reference(i).unwrap()).collect::<Vec<_>>();
    let pairs = refs.iter().zip(result.records()).map(|(reference, row)| (reference, row.row())).collect::<Vec<_>>();
    let SourceReadAnswer::Mysql(MysqlAnswer::MetadataLockContext(answer)) = focus
        .answer_from_originals(basis.source(), basis.records()[0].row(), result.source(), retained.original(), &pairs)
        .unwrap()
    else {
        panic!("expected MetadataLockContext")
    };
    let answer = *answer;
    let episode = episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(
            &focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mysql(MysqlAnswer::MetadataLockContext(Box::new(answer.clone())))),
            },
        )
        .unwrap();
    (basis, result, episode, answer)
}
#[tokio::test]
async fn canonical_both_flavor_tickets_show_everybody_with_a_ticket_without_a_proved_sandwich() {
    for (index, case) in [Case::Mysql, Case::Mariadb, Case::MixedTickets, Case::MissingSql, Case::UnknownTransaction]
        .into_iter()
        .enumerate()
    {
        let (basis, result, episode, answer) = scenario(case, 981_000 + 10 * index as u64).await;
        let history = history(episode, 981_002 + 10 * index as u64).await;
        let output = project(&[&history, &basis, &result], vec![]).unwrap();
        let incident = &output.incidents[0];
        assert!(answer.is_valid());
        assert_eq!(answer.evidence.candidates.len(), 1);
        assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished);
        assert!(incident.blames_no_statement());
        let others = incident.with(Role::Context);
        assert_eq!((others.len(), incident.others().len()), (2, 2));
        let case = &answer.evidence.candidates[0];
        let expected = answer
            .observations
            .iter()
            .filter(|reference| {
                matches!(&reference.native_key, culprit_protocol::NativeRecordIdentity::Activity(actor)
                if case.pending_exclusive.iter().chain(&case.granted_holders).any(|entry| &entry.actor == actor))
            })
            .collect::<Vec<_>>();
        assert!(others.iter().all(|other| other.client.is_some()));
        let mut observed = others.iter().flat_map(|other| other.receipts()).collect::<Vec<_>>();
        observed.sort_by_key(|reference| expected.iter().position(|cited| cited == reference));
        assert_eq!(observed, expected);
        assert_eq!(incident.only(Role::Affected).session_id().as_deref(), Some("701"));
        assert!(incident.session("703").sql().is_none(), "it was asleep");
        assert!(!incident.developer_action.is_empty());
        assert!(!incident.verification.is_empty());
        assert!(!serde_json::to_string(&output).unwrap().contains("mdl-private-canary"));
        assert!(output.findings.is_empty());
    }
}
#[tokio::test]
async fn canonical_partial_changed_ended_unknown_or_other_object_context_cannot_become_a_culprit_or_healthy_absence() {
    for (index, case) in [
        Case::UnknownEvent,
        Case::Prefix,
        Case::ChangedTicket,
        Case::EndedRequest,
        Case::OtherObject,
        Case::UnknownMode,
        Case::Convert,
    ]
    .into_iter()
    .enumerate()
    {
        let (basis, result, episode, answer) = scenario(case, 982_000 + 10 * index as u64).await;
        let history = history(episode, 982_002 + 10 * index as u64).await;
        let output = project(&[&history, &basis, &result], vec![]).unwrap();
        let incident = &output.incidents[0];
        assert!(answer.evidence.candidates.is_empty());
        assert!(incident.others().is_empty());
        assert_eq!(incident.with(Role::Affected).len(), 1);
        assert!(!incident.entry.reasons.is_empty());
    }
}
/// Even when the original waiting request is gone, a reopened metadata-lock
/// frame still proves its full native ticket population, including non-candidates.
#[tokio::test]
async fn reopened_metadata_context_requires_every_original_actor_without_the_basis() {
    let (_, result, saved, answer) = scenario(Case::OtherObject, 983_050).await;
    assert!(answer.evidence.candidates.is_empty());
    assert_eq!(answer.observations.len(), result.records().len());
    let authentic = assert_reopened_response(saved, &result, |answer| {
        let SourceReadAnswer::Mysql(MysqlAnswer::MetadataLockContext(answer)) = answer else { panic!() };
        answer.observations.pop().unwrap();
        assert!(answer.is_valid());
    });
    assert!(authentic.others().is_empty());
}

#[tokio::test]
async fn detached_metadata_lock_candidates_require_the_same_native_tickets_as_live_reads() {
    let (_, _, _, answer) = scenario(Case::Mariadb, 983_030).await;
    assert!(answer.is_valid());
    assert_eq!(answer.evidence.candidates.len(), 1);
    let mut changed = answer.clone();
    changed.evidence.candidates[0].requested_mode = "UNKNOWN".into();
    assert!(!changed.is_valid());
    let mut changed = answer.clone();
    changed.evidence.candidates[0].granted_holders[0].modes[0] = "UNKNOWN".into();
    assert!(!changed.is_valid());
    let mut changed = answer.clone();
    changed.evidence.candidates[0].pending_exclusive[0].durations[0] = "UNKNOWN".into();
    assert!(!changed.is_valid());
    let mut changed = answer.clone();
    changed.evidence.candidates[0].granted_holders[0].requesting_events[0] = "00".into();
    assert!(!changed.is_valid());
    let mut changed = answer.clone();
    changed.evidence.status = culprit_model::blocking::MetadataQueueStatus::Observed;
    assert!(!changed.is_valid());
    let mut changed = answer;
    changed.evidence.issues.clear();
    assert!(!changed.is_valid());
}

#[tokio::test]
async fn metadata_ticket_candidates_belong_to_one_capture_and_its_retained_participants() {
    let (_, _, _, answer) = scenario(Case::Mysql, 983_040).await;
    assert!(answer.is_valid());
    let mut changed = answer.clone();
    changed.evidence.candidates[0].key = "d".repeat(64);
    assert!(!changed.is_valid());
    let mut changed = answer.clone();
    changed.evidence.candidates[0].resource.name.push('x');
    assert!(!changed.is_valid());
    let mut changed = answer.clone();
    changed.evidence.candidates.push(answer.evidence.candidates[0].clone());
    assert!(!changed.is_valid());
    let mut changed = answer.clone();
    let actor = &mut changed.evidence.candidates[0].granted_holders[0].actor;
    actor.session.id = "99999".into();
    assert!(actor.is_valid());
    assert!(!changed.is_valid());
    let mut changed = answer.clone();
    changed.observations.clear();
    assert!(!changed.is_valid());
    let mut changed = answer;
    let culprit_protocol::NativeRecordIdentity::Activity(subject) = &mut changed.basis.native_key else { panic!() };
    subject.session.id = "99999".into();
    assert!(changed.basis.is_valid());
    assert!(!changed.is_valid());
}

#[tokio::test]
async fn detached_metadata_lock_answers_preserve_native_owner_and_row_order() {
    let (_, _, _, answer) = scenario(Case::Mysql, 983_020).await;
    let detached: MetadataLockContextAnswer = serde_json::from_slice(&serde_json::to_vec(&answer).unwrap()).unwrap();
    assert!(detached.is_valid());
    let mut reordered = detached.clone();
    reordered.observations.swap(0, 1);
    assert!(!reordered.is_valid());
    let mut duplicate = detached.clone();
    duplicate.observations[1] = duplicate.observations[0].clone();
    duplicate.observations[1].row_ordinal = 1;
    assert!(!duplicate.is_valid());
    let mut changed = detached;
    for context in [&mut changed.basis_context, &mut changed.result_context] {
        let culprit_protocol::CollectionTarget::Database(target) = &mut context.target else { panic!() };
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut context.partition else { panic!() };
        target.engine = culprit_portable_roster::engine_ids::POSTGRES;
        member.engine = target.engine.clone();
    }
    assert!(changed.result_context.same_local_database_owner(&changed.basis_context));
    assert!(!changed.is_valid());
}

#[tokio::test]
async fn a_replayed_row_receipt_changed_capture_or_foreign_native_owner_cannot_replace_the_authenticated_answer() {
    let (basis, result, episode, answer) = scenario(Case::Mysql, 983_000).await;
    let stage = episode.source_reads.get(SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext)).unwrap();
    assert!(episode.transition_source_read(&stage.focus, SourceReadStageState::Collecting).is_err());
    let original = result.verified_original().unwrap();
    let mut refs = (0..result.records().len()).map(|i| original.reference(i).unwrap()).collect::<Vec<_>>();
    refs[1] = refs[0].clone();
    let pairs = refs.iter().zip(result.records()).map(|(reference, row)| (reference, row.row())).collect::<Vec<_>>();
    assert!(
        stage
            .focus
            .answer_from_originals(
                basis.source(),
                basis.records()[0].row(),
                result.source(),
                original.original(),
                &pairs
            )
            .is_err()
    );
    let (_, other, _, _) = scenario(Case::Mysql, 983_010).await;
    let other_original = other.verified_original().unwrap();
    let other_refs = (0..other.records().len()).map(|i| other_original.reference(i).unwrap()).collect::<Vec<_>>();
    let foreign_rows =
        other_refs.iter().zip(other.records()).map(|(receipt, row)| (receipt, row.row())).collect::<Vec<_>>();
    assert!(
        stage
            .focus
            .answer_from_originals(
                basis.source(),
                basis.records()[0].row(),
                result.source(),
                original.original(),
                &foreign_rows,
            )
            .is_err()
    );
    let mut changed = answer;
    changed.result_context.partition = SourcePartition::Target;
    assert!(!changed.is_valid());
}
#[cfg(feature = "collector")]
#[tokio::test]
async fn the_existing_local_capture_owner_seals_the_selected_cohort_and_reopens_it_without_native_queries() {
    let (source, rows) = crate::capture_fixtures::mysql_metadata_context::metadata_lock_context_evidence(Case::Mysql);
    let fixture =
        culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture::activity(source, rows)
            .await;
    assert_eq!(fixture.manifest.status, CollectionStatus::Complete);
    assert_eq!(fixture.manifest.source_queries, 0);
    // This canonical-file fixture has no database/provider and adds no synthesis reread.
    let source = fixture.manifest.description.as_ref().unwrap();
    assert!(source.asked_sessions().is_some());
}

#[tokio::test]
async fn a_recorded_answer_without_its_selected_native_cohort_keeps_history_and_exposes_missing_context() {
    let (basis, _result, episode, _answer) = scenario(Case::Mysql, 984_000).await;
    let history = history(episode, 984_002).await;
    let output = project(&[&history, &basis], vec![]).unwrap();
    let incident = &output.incidents[0];
    assert!(incident.others().is_empty());
    assert_eq!(incident.with(Role::Affected).len(), 1);
    assert!(
        incident
            .entry
            .reasons
            .iter()
            .any(|reason| reason == &culprit_model::t!("view.metadata_queue.candidate.missing"))
    );
}

#[tokio::test]
async fn mysql_and_mariadb_permission_unavailable_and_three_ticket_cohorts_never_manufacture_a_proved_queue() {
    // Even with three same-table tickets across both MySQL and MariaDB flavors, the absent pending-blocker edge
    // keeps the cause open and never claims a proved three-actor sandwich or lock escalation.
    for (idx, case) in [Case::Mysql, Case::Mariadb].into_iter().enumerate() {
        let (basis, result, episode, answer) = scenario(case, 985_000 + (idx as u64) * 10).await;
        let history = history(episode.clone(), 985_002 + (idx as u64) * 10).await;
        let output = project(&[&history, &basis, &result], vec![]).unwrap();
        let [incident] = output.incidents.as_slice() else { panic!() };
        assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished);
        assert!(incident.blames_no_statement());
        assert!(
            answer.evidence.issues.contains(&culprit_model::blocking::MetadataQueueIssue::PendingBlockerNotExposed)
        );
        assert!(!incident.claimed().to_ascii_lowercase().contains("escalat"));
    }

    // Deferred / permission-denied Performance Schema metadata_locks stage retains the victim without healthy absence.
    let input = metadata_lock_original();
    let basis = retained(input.source, vec![input.original.record], 985_040).await;
    let original = basis.verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    let TelemetryRecord::Activity(actor) = &basis.records()[0].row().record else { panic!() };
    let update = observe_diagnostic_activity(
        basis.source(),
        original.original(),
        &[DiagnosticActivityRow { reference: &reference, observation: actor }],
        None,
        &ActivityPolicy::default(),
        "2020-01-01T12:00:01Z",
    )
    .unwrap();
    let episode = update
        .checkpoint
        .episodes
        .into_iter()
        .find(|ep| matches!(ep.signal, DiagnosticSignal::LockWait { .. }))
        .unwrap();
    let focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext),
        &episode,
        basis.source(),
        &reference,
        basis.records()[0].row(),
    )
    .unwrap()
    .unwrap();
    let deferred = episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(
            &focus,
            SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::EvidenceUnavailable },
        )
        .unwrap();
    let deferred_hist = history(deferred, 985_042).await;
    let deferred_out = project(&[&deferred_hist, &basis], vec![]).unwrap();
    let [deferred_inc] = deferred_out.incidents.as_slice() else { panic!() };
    assert_eq!(deferred_inc.with(Role::Affected).len(), 1);
    assert!(deferred_inc.others().is_empty());
    assert_eq!(deferred_inc.case.status, DerivedAttributionStatus::Unestablished);
}

#[cfg(all(feature = "collector", feature = "mysql-native-tests"))]
mod native;
