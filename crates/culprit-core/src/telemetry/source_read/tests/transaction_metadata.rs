//! Canonical model originals exercise two observations; none qualifies native source cost.
use super::{
    CollectionBudget, DatabaseIdentity, DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticEpisode,
    DiagnosticInvestigationIntent, DiagnosticLifecycle, DiagnosticRevision, NativeIdentity, RecipeAdmission,
    RecipeCostScope, SourceObservation, SourcePartition, SourceReadExecutionScope, SourceReadFocus,
    SourceReadPrerequisite, SourceReadQuestion, SourceReadStageState, SourceReadStages, TelemetryRecord, digest,
};
use crate::facts::EngineFact;
use crate::telemetry::DiagnosticFocusPlan;
use crate::telemetry::SourceReadAnswer;
use crate::telemetry::transaction_metadata::tests::{cache, slru};
use culprit_model::identity::BlockingRequestState;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_postgres_knowledge::source_question::{PostgresAnswer, PostgresPrerequisite};
use culprit_postgres_knowledge::transaction_metadata::{
    MAX_TRANSACTION_METADATA_OBSERVATIONS, TransactionMetadataAnswer, TransactionMetadataWait,
};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::source_read::ReadQuestion;
mod continuation;
mod fixture;
mod late;
use fixture::*;

#[test]
fn an_incident_has_a_place_for_every_question_that_its_engine_can_be_asked() {
    // An incident belongs to one server, so another engine's questions take none of its places.
    let engines: std::collections::BTreeSet<_> =
        SourceReadQuestion::all().filter_map(|question| question.admission_owner()).collect();
    assert!(engines.len() > 1);
    // Only this question is asked again, as its own continuation.
    let again = MAX_TRANSACTION_METADATA_OBSERVATIONS - 1;
    for engine in engines {
        let questions = SourceReadQuestion::all().filter(|question| question.accepts_engine(&engine)).count();
        assert!(questions + again <= crate::telemetry::MAX_SOURCE_READ_STAGES, "{engine:?} has {questions} questions");
    }
}

pub(super) fn result_context() -> culprit_protocol::NativeReadContext {
    trial().answer.result_context
}

#[test]
fn selecting_the_whole_metadata_collection_still_requires_its_native_source() {
    super::single_source::assert_collection_source(
        SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
        &result_context(),
        culprit_postgres_knowledge::transaction_metadata::POSTGRES_TRANSACTION_METADATA_SOURCE,
    );
}

#[test]
fn the_metadata_point_cannot_belong_to_an_empty_or_multirow_result() {
    let trial = trial();
    let TelemetryRecord::Operational(point) = &trial.point.record else { panic!() };
    let Some(EngineFact::Postgres(point)) = point.body.engine_fact() else { panic!() };
    assert!(point.answering_point(&trial.point_source).is_some());
    for records in [0, 2] {
        let mut source = trial.point_source.clone();
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        snapshot.records = records;
        let [coverage] = snapshot.sources.as_mut_slice() else { panic!() };
        *coverage = culprit_model::StateSourceCoverage::observed(coverage.source.clone(), records, false);
        assert!(snapshot.is_valid());
        assert!(point.answering_point(&source).is_none());
    }
}

#[test]
fn the_single_transaction_metadata_receipt_keeps_its_source_ordinal_and_nullable_slots() {
    let answer = trial().answer;
    let wire = serde_json::to_value(&answer).unwrap();
    let restored = serde_json::from_value::<TransactionMetadataAnswer>(wire.clone()).unwrap();
    assert_eq!(restored, answer);
    assert!(restored.is_valid());
    for name in ["observation", "request_end"] {
        let mut missing = wire.clone();
        missing.as_object_mut().unwrap().remove(name);
        assert!(serde_json::from_value::<TransactionMetadataAnswer>(missing).is_err());
    }
    let mut empty = answer.clone();
    empty.observation = None;
    empty.request_end = None;
    empty.overflowed_backends.clear();
    empty.source_state = culprit_model::coverage::SourceState::Empty;
    let empty = serde_json::from_slice::<TransactionMetadataAnswer>(&serde_json::to_vec(&empty).unwrap()).unwrap();
    assert!(empty.is_valid());
    let mut another_row = answer.clone();
    another_row.observation.as_mut().unwrap().row_ordinal = 1;
    assert!(!another_row.is_valid());
    let mut another_source = answer;
    let culprit_protocol::NativeRecordIdentity::Operational { source, .. } =
        &mut another_source.observation.as_mut().unwrap().native_key
    else {
        panic!()
    };
    *source = "different-source".into();
    assert!(!another_source.is_valid());
}

#[test]
fn a_stored_result_without_an_answer_never_settles_a_question() {
    let trial = trial();
    let question = SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata);
    let answered = trial.checkpoint.episodes.iter().find_map(|episode| episode.source_reads.get(question)).unwrap();
    let capture = trial.answer.result;
    assert_eq!(answered.result(), Some(&capture));
    let mut wire = serde_json::to_value([answered]).unwrap();
    assert!(serde_json::from_value::<SourceReadStages>(wire.clone()).is_ok());
    wire[0]["state"] = serde_json::json!({ "kind": "captured", "capture": capture });
    assert!(serde_json::from_value::<SourceReadStages>(wire).is_err());
    let outcome = crate::telemetry::DiagnosticInvestigationOutcome::Captured { capture, found: None };
    assert!(outcome.source_read_state::<SourceReadAnswer>().is_none());
}

#[test]
fn a_second_exact_observation_preserves_initial_answer_and_stage_identity_across_roundtrip() {
    let trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    let first = episode.source_reads.get(focus.question).unwrap().clone();
    let enrolled = episode.enroll_source_read(focus.clone()).unwrap();
    assert_eq!(enrolled.source_reads.len(), MAX_TRANSACTION_METADATA_OBSERVATIONS);
    assert_eq!(enrolled.source_reads.get(focus.question), Some(&first));
    let second = enrolled.source_reads.get_focus(&focus).unwrap();
    assert_ne!(first.key(&episode.id).unwrap(), second.key(&episode.id).unwrap());
    let restored: DiagnosticEpisode = serde_json::from_slice(&serde_json::to_vec(&enrolled).unwrap()).unwrap();
    assert!(restored.is_valid());
    assert_eq!(
        restored.source_reads.get_focus(&focus).unwrap().key(&episode.id).unwrap(),
        second.key(&episode.id).unwrap()
    );
    assert_eq!(restored.source_read_capture(focus.question), Some(&trial.answer.result));
    let revision =
        DiagnosticRevision::between(Some(&episode), enrolled.clone(), "2020-01-01T12:01:11Z").unwrap().unwrap();
    let SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation {
        continuation,
    }) = &focus.prerequisite
    else {
        panic!()
    };
    for reference in [episode.first.clone(), focus.basis.as_ref().clone(), continuation.previous.clone()] {
        assert!(revision.inputs.contains(&reference));
        assert!(revision.referenced_evidence().unwrap().iter().any(|link| matches!(link.target, culprit_protocol::DiagnosticAncestryTarget::Record(value) if value == &reference)));
    }
    assert!(matches!(restored.plan_source_read_focus(&focus, &source, &row).unwrap(), DiagnosticFocusPlan::Ready(_)));
    assert!(restored.enroll_source_read(focus.clone()).unwrap().source_reads == restored.source_reads);
    assert!(restored.transition_source_read(&first.focus, SourceReadStageState::Collecting).is_err());
}
#[test]
fn the_latest_metadata_trigger_requires_its_exact_export_envelope() {
    let trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    assert_eq!(*focus.basis, reference);
    for changed in [
        crate::telemetry::ExportedRecord { batch_id: digest(b"another-batch"), ..row.clone() },
        crate::telemetry::ExportedRecord { representation_version: row.representation_version + 1, ..row.clone() },
    ] {
        assert_eq!(changed.record, row.record);
        assert!(reference.validate_export(&source, &changed).is_err());
        assert!(SourceReadFocus::from_followup_input(focus.question, &episode, &source, &reference, &changed).is_err());
    }
}

#[test]
fn a_third_observation_or_changed_same_ordinal_focus_cannot_replace_either_stage() {
    let trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    let enrolled = episode.enroll_source_read(focus.clone()).unwrap();
    let mut changed = focus.clone();
    changed.basis.payload_sha256 = digest(b"changed same ordinal").into();
    assert!(enrolled.enroll_source_read(changed).is_err());
    assert!(
        SourceReadFocus::from_followup_input(focus.question, &enrolled, &source, &reference, &row).unwrap().is_none()
    );
    let mut invalid = focus.clone();
    invalid.question = SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory);
    assert!(!invalid.is_valid());
    let stages = vec![
        enrolled.source_reads.get(focus.question).unwrap().clone(),
        enrolled.source_reads.get_focus(&focus).unwrap().clone(),
        enrolled.source_reads.get_focus(&focus).unwrap().clone(),
    ];
    assert!(SourceReadStages::from_stages(stages.clone()).is_err());
    assert!(serde_json::from_value::<SourceReadStages>(serde_json::to_value(stages).unwrap()).is_err());
    assert!(SourceReadStages::from_stages(vec![enrolled.source_reads.get_focus(&focus).unwrap().clone()]).is_err());
    let mut missing_owner = focus.clone();
    let SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation {
        continuation,
    }) = &mut missing_owner.prerequisite
    else {
        panic!()
    };
    let SourcePartition::InstanceLocal { member, .. } = &mut continuation.request.partition else { panic!() };
    *member = None;
    assert!(!missing_owner.is_valid());
}
#[test]
fn fresh_participant_and_native_owner_are_required_and_old_or_ended_answers_do_not_nominate() {
    let trial = trial();
    let (episode, source, row, _) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    assert!(
        SourceReadFocus::from_followup_input(
            SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
            &episode,
            &trial.source,
            &episode.first,
            &trial.original
        )
        .unwrap()
        .is_none()
    );
    for change in ["role", "member", "process", "statement", "wait"] {
        let mut source = source.clone();
        let mut record = row.record.clone();
        match change {
            "role" => {
                let SourceObservation::Activity { snapshot: frame, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                frame.database_writable = None;
            }
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    panic!()
                };
                member.native = NativeIdentity::new("foreign-member");
            }
            "process" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!() };
                *epoch = Some("foreign-process".into());
                if let SourceObservation::Activity { snapshot: frame, header: None, scope: None } =
                    &mut source.observation
                {
                    frame.epoch = Some("foreign-process".into());
                }
            }
            "statement" => {
                let TelemetryRecord::Activity(actor) = &mut record else { panic!() };
                actor.statement_identity = Some(NativeIdentity::new("foreign-statement"));
            }
            _ => {
                let TelemetryRecord::Activity(actor) = &mut record else { panic!() };
                actor.wait = None;
            }
        }
        let (observed, source, changed, actual) = recorded(&trial, source, record, "2020-01-01T12:01:10Z", 4);
        assert!(
            !matches!(
                SourceReadFocus::from_followup_input(
                    SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
                    &observed,
                    &source,
                    &actual,
                    &changed
                ),
                Ok(Some(_))
            ),
            "{change}"
        );
    }
    for end in [BlockingRequestState::Changed, BlockingRequestState::Missing] {
        let ended = trial_with_end(end);
        let (episode, source, row, reference) = fresh(&ended, "2020-01-01T12:01:10Z", 3);
        assert!(
            SourceReadFocus::from_followup_input(
                SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
                &episode,
                &source,
                &reference,
                &row
            )
            .unwrap()
            .is_none()
        );
    }
}
#[test]
fn prior_point_authentication_cannot_be_replaced_by_another_canonical_source_or_body() {
    let trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    let SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation {
        continuation,
    }) = &focus.prerequisite
    else {
        panic!()
    };
    let prior =
        || crate::telemetry::DiagnosticOriginalRow { reference: &continuation.previous, record: &trial.point.record };
    let TelemetryRecord::Operational(point) = &trial.point.record else { panic!() };
    assert!(focus.matches_prerequisite_input(&source, &row, &trial.point_source, &[prior()]));
    let mut changed = point.clone();
    changed.key = digest(b"changed prior point");
    assert!(!focus.matches_prerequisite_input(
        &source,
        &row,
        &trial.point_source,
        &[crate::telemetry::DiagnosticOriginalRow {
            reference: &continuation.previous,
            record: &TelemetryRecord::Operational(changed)
        }]
    ));
    assert!(!focus.matches_prerequisite_input(&source, &row, &trial.point_source, &[]));
    assert!(!focus.matches_prerequisite_input(&source, &row, &trial.point_source, &[prior(), prior()]));
    let mut wrong = trial.point_source.clone();
    wrong.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::POSTGRES, "other", "fixture.invalid", 5432, None)
            .into();
    assert!(!focus.matches_prerequisite_input(&source, &row, &wrong, &[prior()]));
}

fn qualified_recipe(
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
) -> (super::RecipeDescriptor, culprit_model::ComponentVersion) {
    let (mut recipe, component) = super::recipe(&super::original());
    recipe.id = "fixture.transaction-metadata".into();
    recipe.selector = focus.question.selector();
    let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { panic!() };
    receipt.recipe_id = recipe.id.clone();
    receipt.selector = recipe.selector.clone();
    receipt.scope = RecipeCostScope::NativeRead(execution.clone());
    (recipe, component)
}

#[test]
fn completed_second_observation_keeps_both_receipts_and_cannot_nominate_a_third() {
    let mut trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    let TelemetryRecord::Activity(actor) = &row.record else { panic!() };
    let (result_source, result, receipt) =
        point(&focus, &source, actor, "2020-01-01T12:01:12Z", "2020-01-01T12:01:13Z", "2020-01-01T12:01:14Z", 4);
    let SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(answer)) = focus
        .answer_from_originals(&source, &row, &result_source, &receipt.capture_ref(), &[(&receipt, &result)])
        .unwrap()
    else {
        panic!("expected TransactionMetadata")
    };
    let answer = *answer;
    let enrolled = episode.enroll_source_read(focus.clone()).unwrap();
    let execution =
        SourceReadExecutionScope::from_context(focus.question, &source.activity_read_context().unwrap()).unwrap();
    let (recipe, component) = qualified_recipe(&focus, &execution);
    let intent = DiagnosticInvestigationIntent::new_source_read(
        &enrolled,
        &recipe,
        focus.clone(),
        execution,
        &component,
        &CollectionBudget::default(),
    )
    .unwrap();
    let collecting = enrolled.transition_source_read(&focus, SourceReadStageState::Collecting).unwrap();
    let complete = |episode: &DiagnosticEpisode| {
        episode.complete_source_read_from_originals(
            &intent,
            &source,
            &row,
            &result_source,
            &receipt.capture_ref(),
            &[(&receipt, &result)],
        )
    };
    let stopped = collecting
        .transition_source_read(
            &focus,
            SourceReadStageState::Stopped {
                issue: DiagnosticAnalysisIssue::SourceUnavailable {
                    code: None,
                    stopped: Some(culprit_protocol::CollectionStop::Cancelled),
                },
            },
        )
        .unwrap();
    assert!(complete(&stopped).is_err());
    let completed = complete(&collecting).unwrap();
    assert!(complete(&completed).is_err());
    let expected = collecting
        .transition_source_read(
            &focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(Box::new(
                    answer.clone(),
                )))),
            },
        )
        .unwrap();
    assert_eq!(completed, expected);
    assert_eq!(completed.source_read_captures().collect::<Vec<_>>(), vec![&trial.answer.result, &answer.result]);
    let mut revision =
        DiagnosticRevision::between(Some(&collecting), completed.clone(), "2020-01-01T12:01:14Z").unwrap().unwrap();
    assert_eq!(revision.inputs.first(), Some(&completed.latest));
    assert_eq!(revision.inputs.iter().filter(|input| *input == &receipt).count(), 1);
    revision.inputs.retain(|input| input != &receipt);
    revision.id = revision.expected_id().unwrap();
    assert!(!revision.is_valid(), "the second answer needs its own observation receipt");
    assert!(!completed.has_owed_question());
    let first = completed.source_reads.get(focus.question).unwrap().clone();
    let mut forged = answer;
    forged.mechanism = TransactionMetadataWait::MultiXact;
    let mut stages = completed.source_reads.iter().cloned().collect::<Vec<_>>();
    stages[1].state = SourceReadStageState::Answered {
        answer: Box::new(SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(Box::new(forged)))),
    };
    assert!(SourceReadStages::from_stages(stages).is_err());
    trial.checkpoint.episodes = vec![completed];
    let (later, source, row, reference) = fresh(&trial, "2020-01-01T12:02:20Z", 5);
    assert_eq!(later.source_reads.get(focus.question), Some(&first));
    assert!(SourceReadFocus::from_followup_input(focus.question, &later, &source, &reference, &row).unwrap().is_none());
}
#[test]
fn a_child_only_signal_does_not_acquire_phantom_primary_debt_after_its_stage_stops() {
    let trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    let enrolled = episode.enroll_source_read(focus.clone()).unwrap();
    let stopped = enrolled
        .transition_source_read(&focus, SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::Unsupported })
        .unwrap();
    assert_eq!(stopped.analysis, DiagnosticAnalysisStatus::Pending);
    assert!(!stopped.has_owed_question());
    let mut invented_primary = stopped.clone();
    invented_primary.analysis = DiagnosticAnalysisStatus::Analyzed;
    assert!(DiagnosticRevision::between(Some(&stopped), invented_primary, "2020-01-01T12:01:12Z").is_err());
}
#[test]
fn recovery_stops_unstarted_continuation_without_erasing_first_or_clearing_inflight_work() {
    let trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    let first = episode.source_reads.get(focus.question).unwrap().clone();
    let enrolled = episode.enroll_source_read(focus.clone()).unwrap();
    for original in [
        enrolled.clone(),
        enrolled
            .transition_source_read(
                &focus,
                SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::CostUnqualified },
            )
            .unwrap(),
    ] {
        let recovered = recover_after_quiet_minutes(&trial, original, "2020-01-01T12:17:00Z");
        assert_eq!(recovered.lifecycle, DiagnosticLifecycle::Resolved);
        assert!(recovered.recovery.is_some());
        assert_eq!(recovered.source_reads.get(focus.question), Some(&first));
        assert_eq!(recovered.source_reads.get_focus(&focus).unwrap().state, SourceReadStageState::Recovered);
        assert!(!recovered.retained_in_checkpoint());
        assert!(matches!(
            recovered.plan_source_read_focus(&focus, &source, &row).unwrap(),
            DiagnosticFocusPlan::NotRequired
        ));
    }
    let collecting = enrolled.transition_source_read(&focus, SourceReadStageState::Collecting).unwrap();
    let recovered = recover_after_quiet_minutes(&trial, collecting, "2020-01-01T12:17:00Z");
    assert_eq!(recovered.source_reads.get(focus.question), Some(&first));
    assert_eq!(recovered.source_reads.get_focus(&focus).unwrap().state, SourceReadStageState::Collecting);
    assert!(recovered.has_owed_question(), "recovery is not an acknowledgement of native cancellation");
}
#[test]
fn actual_intent_uses_the_same_exact_observation_key_and_unqualified_or_foreign_receipt_refuses() {
    let trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    let episode = episode.enroll_source_read(focus.clone()).unwrap();
    let execution =
        SourceReadExecutionScope::from_context(focus.question, &source.activity_read_context().unwrap()).unwrap();
    let (mut recipe, component) = qualified_recipe(&focus, &execution);
    let intent = DiagnosticInvestigationIntent::new_source_read(
        &episode,
        &recipe,
        focus.clone(),
        execution.clone(),
        &component,
        &CollectionBudget::default(),
    )
    .unwrap();
    assert_eq!(
        intent.episode_stage_key().unwrap(),
        episode.source_reads.get_focus(&focus).unwrap().key(&episode.id).unwrap()
    );
    let stored: DiagnosticInvestigationIntent = serde_json::from_value(serde_json::to_value(&intent).unwrap()).unwrap();
    assert_eq!(stored.episode_stage_key().unwrap(), intent.episode_stage_key().unwrap());
    let mut foreign = recipe.clone();
    let RecipeAdmission::Measured(receipt) = &mut foreign.admission else { panic!() };
    let RecipeCostScope::NativeRead(SourceReadExecutionScope::Local(scope)) = &mut receipt.scope else { panic!() };
    let SourcePartition::InstanceLocal { epoch, .. } = &mut scope.partition else { panic!() };
    *epoch = Some("foreign-process".into());
    assert!(
        DiagnosticInvestigationIntent::new_source_read(
            &episode,
            &foreign,
            focus.clone(),
            execution.clone(),
            &component,
            &CollectionBudget::default()
        )
        .is_err()
    );
    recipe.admission = RecipeAdmission::Unqualified;
    assert!(
        DiagnosticInvestigationIntent::new_source_read(
            &episode,
            &recipe,
            focus,
            execution,
            &component,
            &CollectionBudget::default()
        )
        .is_err()
    );
}

#[test]
fn the_activity_and_focused_receipts_keep_their_original_wire_domains_and_tuple_order() {
    use culprit_protocol::{SnapshotCaptureHeader, capture_digest};

    let trial = trial();
    let source = &trial.source;
    let SourceObservation::Activity { snapshot, header: None, scope: None } = &source.observation else {
        panic!("expected an ordinary activity read")
    };
    let TelemetryRecord::Activity(row) = &trial.original.record else { panic!("expected activity") };
    let target = source.target.telemetry_id().unwrap();
    let scope = (&snapshot.epoch, snapshot.population, snapshot.scope, ());
    let activity_scope =
        capture_digest(&("outbox-source-v1", &target, &source.source, (&source.partition, scope))).unwrap();
    let expected = format!(r#"{{"scope_id":"{activity_scope}","range":{{"kind":"current"}}}}"#);
    assert_eq!(serde_json::to_vec(&source.captured_range().unwrap()).unwrap(), expected.as_bytes());

    let position = (&trial.original.capture.observation_id, &row.key);
    let native = (&snapshot.epoch, snapshot.population, snapshot.scope, position);
    let activity_id =
        capture_digest(&("activity-observation-v1", &target, &source.source, (&source.partition, native))).unwrap();
    assert_eq!(trial.original.record_id.as_deref(), Some(activity_id.as_str()));

    let source = &trial.point_source;
    let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } =
        &source.observation
    else {
        panic!("expected the focused source")
    };
    let TelemetryRecord::Operational(point) = &trial.point.record else { panic!("expected the native point") };
    assert_eq!(source.partition, SourcePartition::Target);
    let focus = &header.focus_key;
    let focused_scope = capture_digest(&("outbox-source-v1", &target, &source.source, (focus, ()))).unwrap();
    let expected = format!(r#"{{"scope_id":"{focused_scope}","range":{{"kind":"focused","key":"{focus}"}}}}"#);
    assert_eq!(serde_json::to_vec(&source.captured_range().unwrap()).unwrap(), expected.as_bytes());

    let position = (&trial.point.capture.observation_id, &point.source, &point.key);
    let point_id = capture_digest(&("state-observation-v1", &target, &source.source, (focus, position))).unwrap();
    assert_eq!(trial.point.record_id.as_deref(), Some(point_id.as_str()));
    let observation = trial.answer.observation.as_ref().unwrap();
    assert_eq!(trial.point.record_id.as_ref(), Some(&observation.record_id));
    assert_eq!(trial.point.payload_sha256().unwrap(), observation.payload_sha256);
}
