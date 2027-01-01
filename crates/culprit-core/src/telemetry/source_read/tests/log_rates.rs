use super::{
    CaptureIdentity, CollectionBudget, DiagnosticAnalysisIssue, DiagnosticEpisode, DiagnosticEvidenceRef,
    DiagnosticFocus, DiagnosticInvestigationIntent, DiagnosticLifecycle, DiagnosticRecoveryProof, DiagnosticSignal,
    ExportedRecord, MssqlPrerequisite, Original, RecipeAdmission, SnapshotCaptureHeader, SnapshotDataset,
    SourceObservation, SourceReadPrerequisite, SourceReadQuestion, SourceReadStageState, TelemetryRecord, description,
    digest, original, recipe, result_capture,
};
use crate::telemetry::DiagnosticFocusPlan;
use crate::telemetry::NativeDataset;
use crate::telemetry::{DiagnosticActivityRow, observe_diagnostic_activity};
use crate::telemetry::{EngineSignal, MssqlDiagnosticSignal};
use culprit_mssql::{dataset::MssqlDataset, diagnostic_signal::LogWriteLimit};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::ActivityWaitClass;
use culprit_protocol::collector_fleet::ActivityPolicy;
use culprit_protocol::collector_fleet::MissingIdentity;
use culprit_protocol::source_read::ReadQuestion;

pub(super) fn original_log_wait() -> Original {
    let roster = culprit_portable_roster::builtin_roster();
    let mut value = original();
    let TelemetryRecord::Activity(actor) = &mut value.row.record else { panic!() };
    actor.wait.as_mut().unwrap().class = Some(ActivityWaitClass::LogRateGovernance);
    actor.wait.as_mut().unwrap().native_type = Some("LOG_RATE_GOVERNOR".into());
    let capture = CaptureIdentity { observation_id: "original-log-governance-wait".into(), ..value.row.capture };
    value.row = ExportedRecord::new_in(
        &value.source,
        &capture,
        value.row.record,
        crate::test_support::engine(&roster, &value.source.target.engine()),
    )
    .unwrap();
    let reference =
        DiagnosticEvidenceRef::from_export(&value.source, &digest(b"original-log-manifest"), &value.row, 0).unwrap();
    let TelemetryRecord::Activity(actor) = &value.row.record else { panic!() };
    value.episode = DiagnosticEpisode::start(
        value.source.diagnostic_scope().unwrap(),
        DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::LogRateGovernance {
            key: actor.key.clone(),
            statement_identity: actor.statement_identity.clone(),
            code: None,
            limit: LogWriteLimit::Database,
        })),
        culprit_model::UtcInstant::parse(&value.source.observation.activity().unwrap().at).unwrap(),
        reference,
    )
    .unwrap();
    value.focus = value
        .episode
        .source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents))
        .unwrap()
        .unwrap();
    value
}

#[test]
fn log_wait_justifies_its_own_finite_question_without_a_compiler_answer() {
    let value = original_log_wait();
    assert!(value.episode.report.is_none());
    assert_eq!(value.focus.question, SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents));
    assert_eq!(value.focus.prerequisite, SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedLogRateWait));
    assert!(value.focus.matches_basis(&value.source, &value.row, &value.execution.clone().into()));
    let DiagnosticFocusPlan::Ready(focus) =
        value.episode.plan_source_read_focus(&value.focus, &value.source, &value.row).unwrap()
    else {
        panic!()
    };
    assert_eq!(focus.references().collect::<Vec<_>>(), [&value.episode.first]);
    let enrolled = value.episode.enroll_source_read(value.focus).unwrap();
    assert!(enrolled.has_owed_question());
    assert!(enrolled.needs_question(&focus));
    assert!(enrolled.report.is_none(), "component context does not manufacture a causal diagnosis");
}

#[test]
fn log_wait_prerequisite_preserves_its_wire_shape_and_requires_an_activity_receipt() {
    use culprit_protocol::{NativeRecordIdentity, TelemetryStream};

    let focus = original_log_wait().focus;
    let wire = serde_json::json!({"kind":"mssql","proof":{"kind":"observed-log-rate-wait"}});
    assert_eq!(serde_json::to_value(&focus.prerequisite).unwrap(), wire);
    assert_eq!(serde_json::from_value::<SourceReadPrerequisite>(wire).unwrap(), focus.prerequisite);
    let SourceReadPrerequisite::Mssql(proof) = focus.prerequisite else { panic!() };
    assert!(proof.accepts_basis(&focus.basis, &focus.target));
    let mut wrong_stream = focus.basis.clone();
    wrong_stream.stream = TelemetryStream::OperationalSamples;
    assert!(!proof.accepts_basis(&wrong_stream, &focus.target));
    let mut wrong_key = focus.basis;
    wrong_key.native_key = NativeRecordIdentity::DiagnosticCheckpoint("checkpoint".into());
    assert!(!proof.accepts_basis(&wrong_key, &focus.target));
}

#[test]
fn question_and_prerequisite_are_closed_pairs_and_reject_cross_family_admission() {
    let compiler = original();
    let log = original_log_wait();
    for (mut focus, prerequisite) in [
        (compiler.focus.clone(), log.focus.prerequisite.clone()),
        (log.focus.clone(), compiler.focus.prerequisite.clone()),
    ] {
        focus.prerequisite = prerequisite;
        assert!(!focus.is_valid());
    }
    assert!(!log.focus.matches_basis(&compiler.source, &compiler.row, &compiler.execution.clone().into()));
    assert!(!compiler.focus.matches_basis(&log.source, &log.row, &log.execution.clone().into()));
    for question in SourceReadQuestion::all() {
        let wire = serde_json::to_value(question).unwrap();
        assert_eq!(serde_json::from_value::<SourceReadQuestion>(wire).unwrap(), question);
        if let Some(dataset) = question.dataset() {
            assert!(question.accepts_dataset(dataset));
        }
    }
    assert_eq!(
        serde_json::to_value(compiler.focus.question).unwrap(),
        serde_json::json!({"mssql": "compilation-history"})
    );
    assert!(serde_json::from_value::<SourceReadQuestion>(serde_json::json!({"mysql": "compilation-history"})).is_err());
}

#[test]
fn log_followup_cannot_borrow_a_current_row_epoch_updateability_or_compiler_cost_receipt() {
    let value = original_log_wait();
    let mut changed = value.row.clone();
    changed.capture.observation_id = "later-same-request".into();
    assert!(!value.focus.matches_basis(&value.source, &changed, &value.execution.clone().into()));
    let mut execution = value.execution.clone();
    execution.database_writable = execution.database_writable.map(|writable| !writable);
    assert!(!value.focus.matches_basis(&value.source, &value.row, &execution.into()));
    let mut source = value.source.clone();
    let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    frame.database_writable = None;
    assert!(
        matches!(
            value.episode.plan_source_read_focus(&value.focus, &source, &value.row),
            Err(_)
                | Ok(DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity {
                    part: MissingIdentity::Role
                }))
        ),
        "missing original updateability cannot borrow the saved execution's value"
    );
    let enrolled = value.episode.enroll_source_read(value.focus.clone()).unwrap();
    let (mut qualified, component) = recipe(&original());
    assert!(
        DiagnosticInvestigationIntent::new_source_read(
            &enrolled,
            &qualified,
            value.focus.clone(),
            value.execution.clone(),
            &component,
            &CollectionBudget::default()
        )
        .is_err(),
        "a compiler cost receipt cannot approve a different SQL roster"
    );
    qualified.selector = value.focus.question.selector();
    let RecipeAdmission::Measured(receipt) = &mut qualified.admission else { panic!() };
    receipt.selector = qualified.selector.clone();
    assert!(
        DiagnosticInvestigationIntent::new_source_read(
            &enrolled,
            &qualified,
            value.focus,
            value.execution,
            &component,
            &CollectionBudget::default()
        )
        .is_ok(),
        "controlled receipt only tests routing; the selected native verifier remains mandatory"
    );
}

#[test]
fn actual_wait_survives_resolution_and_completion_retires_only_its_own_question() {
    let value = original_log_wait();
    let about_the_components = DiagnosticFocus::SourceRead { focus: Box::new(value.focus.clone()) };
    let mut enrolled = value.episode.enroll_source_read(value.focus.clone()).unwrap();
    enrolled.lifecycle = DiagnosticLifecycle::Resolved;
    enrolled.recovery = Some(DiagnosticRecoveryProof::CompleteScope {
        capture: crate::test_support::captures::empty_inventory_after(&value.episode.first),
    });
    assert!(enrolled.is_valid());
    assert!(enrolled.needs_question(&about_the_components), "recovery does not erase the original incident");
    let collecting = enrolled.transition_source_read(&value.focus, SourceReadStageState::Collecting).unwrap();
    let mut source = description(&value, "2020-01-01T12:00:03Z");
    let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(_)), scope, .. } =
        &mut source.observation
    else {
        panic!()
    };
    *scope = (value.focus.question).snapshot_scope(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.dataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::HyperscaleLogComponents));
    let mut capture = result_capture(&value);
    capture.source_scope_id = source.captured_range().unwrap().scope_id;
    let (mut qualified, component) = recipe(&original());
    qualified.selector = value.focus.question.selector();
    let RecipeAdmission::Measured(receipt) = &mut qualified.admission else { panic!() };
    receipt.selector = qualified.selector.clone();
    let intent = DiagnosticInvestigationIntent::new_source_read(
        &enrolled,
        &qualified,
        value.focus,
        value.execution,
        &component,
        &CollectionBudget::default(),
    )
    .unwrap();
    assert!(intent.matches_result_source(&source));
    let answered = collecting
        .complete_source_read_from_originals(&intent, &value.source, &value.row, &source, &capture, &[])
        .unwrap();
    assert!(
        collecting
            .complete_source_read_from_originals(
                &intent,
                &value.source,
                &value.row,
                &source,
                &capture,
                &[(&enrolled.first, &value.row)]
            )
            .is_err()
    );
    assert!(
        answered
            .complete_source_read_from_originals(&intent, &value.source, &value.row, &source, &capture, &[])
            .is_err()
    );
    assert_eq!(answered.lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(answered.first, enrolled.first);
    assert_eq!(answered.source_read_captures().collect::<Vec<_>>(), vec![&capture]);
    assert!(!answered.needs_question(&about_the_components));
    assert!(answered.owes_primary_analysis(), "nobody has asked yet who wrote the log");
}

/// The server would refuse it again, or it can be busy for hours, and its incident doesn't stay open for that. A question
/// whose try broke a rule is given up after a few tries.
#[test]
fn only_a_question_whose_tries_are_counted_may_start_after_its_incident() {
    let value = original_log_wait();
    let refusal = culprit_model::error::SourceRefusal::missing_right(&[]);
    let busy = culprit_model::error::PressureReading::without_sample(culprit_model::MeasurementScope::Server, None);
    for (issue, may_start) in [
        (DiagnosticAnalysisIssue::NotPlanned { rule: Some("fixture".into()) }, true),
        (DiagnosticAnalysisIssue::Refused { refusal }, false),
        (DiagnosticAnalysisIssue::PutOff { load: busy }, false),
    ] {
        let enrolled = value.episode.enroll_source_read(value.focus.clone()).unwrap();
        let asked = enrolled.transition_source_read(&value.focus, SourceReadStageState::Collecting).unwrap();
        let active = asked.transition_source_read(&value.focus, SourceReadStageState::Refused { issue }).unwrap();
        assert!(active.transition_source_read(&value.focus, SourceReadStageState::Collecting).is_ok());
        let mut resolved = active;
        resolved.lifecycle = DiagnosticLifecycle::Resolved;
        resolved.recovery = Some(DiagnosticRecoveryProof::CompleteScope {
            capture: crate::test_support::captures::empty_inventory_after(&value.episode.first),
        });
        assert!(resolved.is_valid());
        let asked_again = DiagnosticFocus::SourceRead { focus: Box::new(value.focus.clone()) };
        assert_eq!(resolved.needs_question(&asked_again), may_start);
        let started = resolved.transition_source_read(&value.focus, SourceReadStageState::Collecting);
        assert_eq!(started.is_ok(), may_start);
    }
}

#[test]
fn only_source_classified_request_waits_create_log_incidents_not_matching_display_names() {
    let roster = culprit_portable_roster::builtin_roster();
    for classified in [true, false] {
        let value = original_log_wait();
        let mut row = value.row;
        let TelemetryRecord::Activity(actor) = &mut row.record else { panic!() };
        let wait = actor.wait.as_mut().unwrap();
        // One session alone is worth an incident from a second on.
        wait.elapsed_ms = Some(culprit_model::Counter::new(1_000));
        if !classified {
            wait.class = None;
        }
        let exported = ExportedRecord::new_in(
            &value.source,
            &row.capture,
            row.record,
            crate::test_support::engine(&roster, &value.source.target.engine()),
        )
        .unwrap();
        let reference =
            DiagnosticEvidenceRef::from_export(&value.source, &digest(b"observed-log-input"), &exported, 0).unwrap();
        let TelemetryRecord::Activity(actor) = &exported.record else { panic!() };
        let update = observe_diagnostic_activity(
            &value.source,
            &reference.capture_ref(),
            &[DiagnosticActivityRow { reference: &reference, observation: actor }],
            None,
            &ActivityPolicy::default(),
            "2020-01-01T12:00:03Z",
        )
        .unwrap();
        assert_eq!(
            update
                .checkpoint
                .episodes
                .iter()
                .filter(|episode| matches!(
                    episode.signal,
                    DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::LogRateGovernance { .. }))
                ))
                .count(),
            usize::from(classified)
        );
    }
}
