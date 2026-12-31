//! The collection tests use genuine independent question fixtures as structural model data. An episode still
//! refuses a foreign question's original basis; these tests mint no joint incident or native admission.
use super::{
    CollectionBudget, DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticEpisode, DiagnosticFocus,
    DiagnosticInvestigationIntent, DiagnosticLifecycle, DiagnosticRecoveryProof, DiagnosticRevision, Original,
    SourceReadFocus, SourceReadQuestion, SourceReadStage, SourceReadStageState, SourceReadStages, TelemetryRecord,
    answer_without_rows, completed, digest, original, recipe, result_capture,
};
use crate::telemetry::source_read::scope::servers_have_role;
use crate::telemetry::{DiagnosticFocusPlan, MAX_DIAGNOSTIC_INPUTS, SourceReadExecutionScope};
use culprit_model::{DatabaseIdentity, EngineId, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES, YUGABYTE};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::{
    NativeReadContext, SourcePartition, collector_fleet::MissingIdentity, source_read::ReadQuestion,
};
use culprit_yugabyte_knowledge::source_question::YugabyteQuestion;

const NODE_WORK: SourceReadQuestion = SourceReadQuestion::Yugabyte(YugabyteQuestion::NodeWork);

fn pending(focus: &SourceReadFocus) -> SourceReadStage {
    SourceReadStage::new(focus.clone(), SourceReadStageState::Pending)
}
fn independent_stages() -> (Original, Original, SourceReadStages) {
    let compiler = original();
    let log = super::log_rates::original_log_wait();
    let stages = SourceReadStages::from_stages(vec![pending(&log.focus), pending(&compiler.focus)]).unwrap();
    (compiler, log, stages)
}
#[test]
fn native_question_policies_preserve_each_saved_position_and_the_activity_source() {
    use crate::telemetry::{RecipeSelector, TelemetryCollection};
    use culprit_mysql_knowledge::source_question::MYSQL_METADATA_LOCK_CONTEXT_SOURCE;
    let metadata = SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext);
    let canonical = [
        SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
        SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents),
        SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors),
        SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
        SourceReadQuestion::ReadableSecondaryRecovery,
        SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation),
        SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
        SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
        SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
        metadata,
        SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions),
        SourceReadQuestion::Mysql(MysqlQuestion::GroupMemberLog),
        NODE_WORK,
        SourceReadQuestion::Postgres(PostgresQuestion::SubscriptionWriters),
        SourceReadQuestion::Mysql(MysqlQuestion::ReplicaWriters),
        SourceReadQuestion::Mysql(MysqlQuestion::ConflictLosers),
    ];
    let mut declared: Vec<_> = SourceReadQuestion::all().collect();
    declared.sort_by_key(|question| question.policy().order);
    assert_eq!(declared, canonical);
    for (position, question) in declared.into_iter().enumerate() {
        assert_eq!(question.policy().order, position);
        assert_eq!(question.dataset().is_none(), question == metadata);
    }
    assert_eq!(
        metadata.selector(),
        RecipeSelector::source(TelemetryCollection::Activity, MYSQL_METADATA_LOCK_CONTEXT_SOURCE)
    );
}

/// After a failover, a server can hold a copy that nobody may write to. A question goes there only if its role is known,
/// unless the engine itself says that every server of it writes. A database copy can be a node as well.
#[test]
fn a_question_goes_out_without_a_role_only_on_an_engine_whose_servers_have_none() {
    let asked = |engine: EngineId, kind| {
        let native = NativeIdentity::new;
        let member = SharedResourceIdentity {
            engine: engine.clone(),
            kind,
            namespace: native("cluster"),
            native: native("one"),
        };
        NativeReadContext {
            target: DatabaseIdentity::server(engine, "app", "fixture.invalid", 1000, None).into(),
            partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("started".into()) },
            database_writable: None,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
        }
    };
    let unknown = DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Role };
    let mut refused = 0;
    for (engine, has_role) in [(MSSQL, true), (POSTGRES, true), (MYSQL, true), (YUGABYTE, false)] {
        let questions: Vec<_> = SourceReadQuestion::all().filter(|question| question.accepts_engine(&engine)).collect();
        for kind in [SharedResourceKind::Instance, SharedResourceKind::Node] {
            let silent = asked(engine.clone(), kind);
            assert_eq!(silent.can_be_asked(servers_have_role(&engine), None), !has_role, "{engine:?} {kind:?}");
            for question in questions.iter().filter(|_| has_role) {
                assert!(SourceReadExecutionScope::from_context(*question, &silent).is_err(), "{question:?} {kind:?}");
                assert_eq!(SourceReadExecutionScope::refusal(*question, &silent), unknown, "{question:?} {kind:?}");
                refused += 1;
            }
        }
    }
    assert!(refused >= 2 * 3, "every engine with a role was asked: {refused}");
    let node = asked(YUGABYTE, SharedResourceKind::Node);
    let execution = SourceReadExecutionScope::from_context(NODE_WORK, &node).unwrap();
    assert!(execution.is_valid() && execution.accepts_answer(&node, None), "it's asked");
    // Nobody else goes out with this one.
    let postgres = SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata);
    assert!(!execution.accepts_question(postgres));
}

#[test]
fn recorded_question_collection_is_bounded_unique_and_canonical_without_becoming_episode_authority() {
    let (compiler, log, stages) = independent_stages();
    assert!(stages.is_valid());
    assert_eq!(stages.len(), 2);
    let reversed = SourceReadStages::from_stages(vec![pending(&compiler.focus), pending(&log.focus)]).unwrap();
    assert_eq!(serde_json::to_vec(&stages).unwrap(), serde_json::to_vec(&reversed).unwrap());
    let stored: SourceReadStages = serde_json::from_slice(&serde_json::to_vec(&stages).unwrap()).unwrap();
    assert_eq!(stored, stages);
    assert!(SourceReadStages::from_stages(vec![pending(&compiler.focus), pending(&compiler.focus)]).is_err());
    let duplicate = serde_json::to_vec(&vec![pending(&compiler.focus); SourceReadQuestion::COUNT + 1]).unwrap();
    assert!(serde_json::from_slice::<SourceReadStages>(&duplicate).is_err());
    let enrolled = compiler.episode.enroll_source_read(compiler.focus.clone()).unwrap();
    assert!(enrolled.source_read_needs_admission(&compiler.focus).unwrap());
    assert!(!enrolled.source_read_needs_admission(&log.focus).unwrap());
    assert!(enrolled.enroll_source_read(log.focus).is_err(), "structural data is not another incident's authority");
}
#[test]
fn exact_focus_transition_preserves_siblings_and_rejects_same_question_rebinding() {
    let (compiler, log, mut stages) = independent_stages();
    let sibling = stages.get(log.focus.question).unwrap().clone();
    assert!(stages.transition(&compiler.focus, SourceReadStageState::Recovered, DiagnosticLifecycle::Active).is_err());
    stages.transition(&compiler.focus, SourceReadStageState::Collecting, DiagnosticLifecycle::Active).unwrap();
    assert_eq!(stages.get(log.focus.question), Some(&sibling));
    let mut foreign = compiler.focus.clone();
    foreign.basis.manifest_sha256 = digest(b"foreign-native-original").into();
    assert!(foreign.is_valid());
    assert!(!stages.needs_admission(&foreign, DiagnosticLifecycle::Active));
    let before = stages.clone();
    assert!(
        stages
            .transition(
                &foreign,
                SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::SourceChanged },
                DiagnosticLifecycle::Active
            )
            .is_err()
    );
    assert!(stages.enroll(pending(&foreign), DiagnosticLifecycle::Active).is_err());
    assert_eq!(stages, before);
    // Only the original episode can authorize this question. Test replay against its actual owner.
    let enrolled = compiler.episode.enroll_source_read(compiler.focus.clone()).unwrap();
    let collecting = enrolled.transition_source_read(&compiler.focus, SourceReadStageState::Collecting).unwrap();
    let restored: DiagnosticEpisode = serde_json::from_slice(&serde_json::to_vec(&collecting).unwrap()).unwrap();
    assert!(enrolled.accepts_source_read_transition(&restored));
    assert!(collecting.accepts_source_read_transition(&restored));
    assert!(!collecting.accepts_source_read_transition(&compiler.episode));
    assert!(!collecting.accepts_source_read_transition(&enrolled));
}
#[test]
fn terminal_sibling_cannot_hide_or_rewind_another_admitted_question_after_roundtrip() {
    let (compiler, log, mut stages) = independent_stages();
    stages.transition(&compiler.focus, SourceReadStageState::Collecting, DiagnosticLifecycle::Active).unwrap();
    let capture = result_capture(&compiler);
    stages
        .transition(
            &compiler.focus,
            answer_without_rows(&compiler, &completed(&compiler), &capture),
            DiagnosticLifecycle::Active,
        )
        .unwrap();
    let terminal = stages.get(compiler.focus.question).unwrap().clone();
    let mut empty = SourceReadStages::new();
    assert!(empty.enroll(terminal.clone(), DiagnosticLifecycle::Active).is_err());
    assert!(empty.is_empty());
    stages.transition(&log.focus, SourceReadStageState::Collecting, DiagnosticLifecycle::Active).unwrap();
    let mut stored: SourceReadStages = serde_json::from_slice(&serde_json::to_vec(&stages).unwrap()).unwrap();
    assert_eq!(stored.get(compiler.focus.question), Some(&terminal));
    assert!(stored.get(log.focus.question).unwrap().needs_work());
    assert!(!stored.get(log.focus.question).unwrap().needs_admission());
    assert!(stored.transition(&compiler.focus, SourceReadStageState::Collecting, DiagnosticLifecycle::Active).is_err());
    stored.enroll(pending(&compiler.focus), DiagnosticLifecycle::Active).unwrap();
    assert_eq!(stored.get(compiler.focus.question), Some(&terminal));
    let results = stored.iter().filter_map(SourceReadStage::result).collect::<Vec<_>>();
    assert_eq!(results, vec![&capture]);
}
#[test]
fn exact_question_key_matches_actual_intent_and_keeps_changed_focus_from_replacing_the_stage() {
    let compiler = original();
    let enrolled = compiler.episode.enroll_source_read(compiler.focus.clone()).unwrap();
    let (recipe, component) = recipe(&compiler);
    let intent = DiagnosticInvestigationIntent::new_source_read(
        &enrolled,
        &recipe,
        compiler.focus.clone(),
        compiler.execution.clone(),
        &component,
        &CollectionBudget::default(),
    )
    .unwrap();
    let stage = enrolled.source_reads.get(compiler.focus.question).unwrap();
    assert_eq!(stage.key(&enrolled.id).unwrap(), intent.episode_stage_key().unwrap());
    let mut invalid = enrolled.clone();
    invalid.id.clear();
    assert!(invalid.source_read_focus(compiler.focus.question).is_err());
    assert!(
        enrolled
            .source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents))
            .unwrap()
            .is_none()
    );
    let collecting = enrolled.transition_source_read(&compiler.focus, SourceReadStageState::Collecting).unwrap();
    assert!(collecting.has_owed_question());
    let (result, at) = (enrolled.latest.capture_ref(), "2020-01-01T01:00:00Z");
    let lost = collecting.lose_history(&intent, at).unwrap().unwrap();
    assert!(lost.is_valid() && lost.investigation.is_none());
    let dropped = collecting.drop_answer(&intent, None, at).unwrap().unwrap();
    assert!(dropped.is_valid() && dropped.investigation.is_none());
    let dropped = dropped.episode;
    assert!(dropped.needs_question(&intent.focus));
    dropped.transition_source_read(&compiler.focus, SourceReadStageState::Collecting).unwrap();
    let unanswered = collecting.leave_unanswered(&intent, &result, at).unwrap().unwrap();
    assert!(unanswered.is_valid() && unanswered.investigation.is_some());
    for ended in [lost.episode, unanswered.episode] {
        assert!(!ended.needs_question(&intent.focus));
        let stopped = &ended.source_reads.get(compiler.focus.question).unwrap().state;
        assert!(matches!(stopped, SourceReadStageState::Stopped { .. }), "{stopped:?}");
    }
    assert!(matches!(
        collecting
            .plan_source_read_for_execution(
                &compiler.focus,
                &compiler.source,
                &compiler.row,
                &compiler.execution.clone().into()
            )
            .unwrap(),
        DiagnosticFocusPlan::NotRequired
    ));
}
#[test]
fn episode_wire_requires_the_new_collection_and_never_accepts_the_removed_scalar_field() {
    let compiler = original();
    let enrolled = compiler.episode.enroll_source_read(compiler.focus.clone()).unwrap();
    let mut value = serde_json::to_value(&enrolled).unwrap();
    assert!(value.get("source_read").is_none());
    assert_eq!(value.get("source_reads").unwrap().as_array().unwrap().len(), 1);
    let stored: DiagnosticEpisode = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(stored, enrolled);
    value.as_object_mut().unwrap().remove("source_reads");
    assert!(serde_json::from_value::<DiagnosticEpisode>(value.clone()).is_err());
    value["source_read"] = serde_json::to_value(pending(&compiler.focus)).unwrap();
    assert!(serde_json::from_value::<DiagnosticEpisode>(value).is_err());
}
#[test]
fn one_exhaustive_reference_owner_retains_prerequisites_and_still_obeys_revision_caps() {
    let compiler = original();
    let enrolled = compiler.episode.enroll_source_read(compiler.focus.clone()).unwrap();
    let revision =
        DiagnosticRevision::between(Some(&compiler.episode), enrolled, "2020-01-01T12:00:03Z").unwrap().unwrap();
    for reference in compiler.focus.references() {
        assert!(revision.inputs.contains(reference));
        assert!(revision.referenced_evidence().unwrap().iter().any(|link| {
            matches!(link.target, culprit_protocol::DiagnosticAncestryTarget::Record(value) if value == reference)
        }));
    }
    let mut missing = revision.clone();
    let detail = compiler.focus.prerequisite.references().next().unwrap();
    missing.inputs.retain(|reference| reference != detail);
    missing.id = missing.expected_id().unwrap();
    assert!(!missing.is_valid());
    let mut overflowing = revision;
    for ordinal in 0..MAX_DIAGNOSTIC_INPUTS {
        let mut reference = compiler.focus.basis.as_ref().clone();
        reference.row_ordinal = ordinal as u32;
        reference.payload_sha256 = digest(format!("controlled-distinct-input-{ordinal}").as_bytes()).into();
        if !overflowing.inputs.contains(&reference) {
            overflowing.inputs.push(reference);
        }
    }
    assert!(overflowing.inputs.len() > MAX_DIAGNOSTIC_INPUTS);
    overflowing.id = overflowing.expected_id().unwrap();
    assert!(!overflowing.is_valid());
}
#[test]
fn live_episode_requirement_is_distinct_from_historical_work_and_never_manufactures_recovery() {
    assert!(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors).requires_live_episode());
    assert!(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).requires_live_episode());
    assert!(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata).requires_live_episode());
    assert!(SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext).requires_live_episode());
    for question in [
        SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
        SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents),
        SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
    ] {
        assert!(!question.requires_live_episode());
    }
    let compiler = original();
    let enrolled = compiler.episode.enroll_source_read(compiler.focus.clone()).unwrap();
    assert!(enrolled.recover_source_read_stages().is_err());
    let stopped = enrolled
        .transition_source_read(
            &compiler.focus,
            SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::SourceChanged },
        )
        .unwrap();
    assert_eq!(stopped.lifecycle, DiagnosticLifecycle::Active);
    assert!(stopped.recovery.is_none());
}

#[test]
fn primary_analysis_and_child_debt_remain_independent_and_cannot_advance_in_one_revision() {
    let compiler = original();
    let enrolled = compiler.episode.enroll_source_read(compiler.focus.clone()).unwrap();
    let before = enrolled
        .transition_source_read(
            &compiler.focus,
            SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::CostUnqualified },
        )
        .unwrap();
    let TelemetryRecord::Activity(actor) = &compiler.row.record else { panic!() };
    let DiagnosticFocusPlan::Ready(primary) =
        before.plan_focus(&compiler.source, actor, &compiler.focus.basis).unwrap()
    else {
        panic!("a child refusal does not settle partial primary analysis")
    };
    assert!(before.needs_question(&primary));
    let mut primary_complete = before.clone();
    primary_complete.analysis = DiagnosticAnalysisStatus::Analyzed;
    primary_complete.issue = None;
    let revision =
        DiagnosticRevision::between(Some(&before), primary_complete.clone(), "2020-01-01T12:00:04Z").unwrap().unwrap();
    assert_eq!(revision.episode.source_reads, before.source_reads);
    assert!(!primary_complete.needs_question(&primary));
    assert!(primary_complete.has_owed_question(), "the independently deferred child is still owed");
    let terminal = before
        .transition_source_read(
            &compiler.focus,
            SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::Unsupported },
        )
        .unwrap();
    assert!(terminal.has_owed_question(), "terminal child state cannot hide partial primary work");
    let mut both_changed = terminal.clone();
    both_changed.analysis = DiagnosticAnalysisStatus::Analyzed;
    assert!(
        DiagnosticRevision::between(Some(&before), both_changed, "2020-01-01T12:00:04Z").is_err(),
        "a primary-only transition requires identical child states"
    );
    let mut complete = terminal.clone();
    complete.analysis = DiagnosticAnalysisStatus::Analyzed;
    assert!(DiagnosticRevision::between(Some(&terminal), complete.clone(), "2020-01-01T12:00:04Z").is_ok());
    assert!(!complete.has_owed_question());
}

#[test]
fn recovery_retires_completed_partial_primary_without_faking_complete_analysis_or_erasing_unknown_debt() {
    let original = original();
    assert_eq!(original.episode.analysis, DiagnosticAnalysisStatus::Partial);
    assert!(original.episode.report.is_some());
    let active = original
        .episode
        .enroll_source_read(original.focus.clone())
        .unwrap()
        .transition_source_read(
            &original.focus,
            SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::Unsupported },
        )
        .unwrap();
    assert!(active.has_owed_question(), "the still-adverse primary is independent of its terminal child");
    let mut recovered = active.clone();
    recovered.lifecycle = DiagnosticLifecycle::Resolved;
    recovered.recovery = Some(DiagnosticRecoveryProof::CompleteScope {
        capture: crate::test_support::captures::empty_inventory_after(&original.focus.basis),
    });
    let TelemetryRecord::Activity(actor) = &original.row.record else { panic!() };
    assert!(recovered.is_valid());
    assert_eq!(recovered.analysis, DiagnosticAnalysisStatus::Partial);
    assert_eq!(recovered.report, active.report);
    assert_eq!(recovered.source_reads, active.source_reads);
    assert!(!recovered.has_owed_question());
    assert!(!recovered.retained_in_checkpoint());
    assert_eq!(
        recovered.plan_focus(&original.source, actor, &original.focus.basis).unwrap(),
        DiagnosticFocusPlan::NotRequired
    );
    let revision =
        DiagnosticRevision::between(Some(&active), recovered.clone(), "2020-01-01T12:00:04Z").unwrap().unwrap();
    assert_eq!(revision.episode.analysis, DiagnosticAnalysisStatus::Partial);
    assert_eq!(revision.episode.source_reads, active.source_reads);
    let mut missing = original.episode.clone();
    missing.lifecycle = recovered.lifecycle;
    missing.recovery = recovered.into_history().recovery;
    missing.report = None;
    assert!(missing.is_valid());
    assert!(missing.has_owed_question(), "no retained primary answer cannot be called settled partial work");
    assert!(missing.retained_in_checkpoint());
    assert!(matches!(
        missing.plan_focus(&original.source, actor, &original.focus.basis).unwrap(),
        DiagnosticFocusPlan::Ready(_)
    ));
}

#[test]
fn qualified_recovery_preserves_unperformed_primary_and_independently_admitted_historical_child_work() {
    let original = original();
    let TelemetryRecord::Activity(actor) = &original.row.record else { panic!() };
    for state in
        [DiagnosticAnalysisStatus::Pending, DiagnosticAnalysisStatus::Deferred, DiagnosticAnalysisStatus::Collecting]
    {
        let mut recovered = original.episode.clone();
        recovered.lifecycle = DiagnosticLifecycle::Resolved;
        recovered.recovery = Some(DiagnosticRecoveryProof::CompleteScope {
            capture: crate::test_support::captures::empty_inventory_after(&original.focus.basis),
        });
        recovered.analysis = state;
        recovered.issue =
            (state == DiagnosticAnalysisStatus::Deferred).then_some(DiagnosticAnalysisIssue::CostUnqualified);
        assert!(recovered.is_valid());
        assert!(recovered.has_owed_question(), "{state:?}");
        let DiagnosticFocusPlan::Ready(focus) =
            recovered.plan_focus(&original.source, actor, &original.focus.basis).unwrap()
        else {
            panic!("the original primary was not yet performed: {state:?}")
        };
        assert!(recovered.needs_question(&focus));
    }
    let collecting = original
        .episode
        .enroll_source_read(original.focus.clone())
        .unwrap()
        .transition_source_read(&original.focus, SourceReadStageState::Collecting)
        .unwrap();
    let mut recovered = collecting.clone();
    recovered.lifecycle = DiagnosticLifecycle::Resolved;
    recovered.recovery = Some(DiagnosticRecoveryProof::CompleteScope {
        capture: crate::test_support::captures::empty_inventory_after(&original.focus.basis),
    });
    assert!(recovered.has_owed_question(), "an admitted native child still owes actual settlement");
    assert!(recovered.retained_in_checkpoint());
    assert!(recovered.needs_question(&DiagnosticFocus::SourceRead { focus: Box::new(original.focus.clone()) }));
    let capture = result_capture(&original);
    let answer = answer_without_rows(&original, &completed(&original), &capture);
    let captured = recovered.transition_source_read(&original.focus, answer).unwrap();
    assert_eq!(captured.analysis, DiagnosticAnalysisStatus::Partial);
    assert!(!captured.retained_in_checkpoint());
}
