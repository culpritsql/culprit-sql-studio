//! Two sessions can run the same statement with the same plan. What one read shows of it answers both incidents.
use super::relational_input::{Fixture, capture, fixture_with};
use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, ExportedRecord, MssqlCurrentExecutionProfilePoint, NativeDataset,
    SnapshotDataset, SourceObservation, SourceReadFocus, SourceReadQuestion, SourceReadStageState,
    StateSnapshotDescription, TelemetryRecord, activity::tests::native_session_context,
};
use culprit_model::{
    SourceContinuity, StateSourceCoverage, UtcInstant,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    plan::digest,
};
use culprit_mssql::{
    activity::session_context::MssqlRequestExecution,
    dataset::MssqlDataset,
    request_work::{
        execution_profile::{
            CURRENT_EXECUTION_PROFILE_SOURCE, MssqlExecutionOperators, MssqlExecutionOperatorsUnavailable,
            MssqlExecutionProfiles, MssqlOperatorThreadProfile, MssqlSelectedWorkers,
        },
        original::MssqlCurrentRequestPlan,
    },
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    ActivityPopulation, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, SourcePartition,
    diagnostic_scope::DiagnosticPopulation,
};

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile);
const READ_AT: &str = "2020-01-01T12:00:03.5Z";

/// A session whose request has run for seven minutes, and the question what its plan does right now.
fn session(id: &str) -> (Fixture, SourceReadFocus, DiagnosticEpisode) {
    let seen = fixture_with(true, |actor| {
        let login = actor.key.session.generation.clone();
        native_session_context(actor, "running", &login);
        actor.key.session.id = id.into();
        actor.query_hash = Some("0123456789ABCDEF".into());
        let context = actor.session_context.as_mut().unwrap().native.as_mut().unwrap();
        let crate::telemetry::SessionNativeContext::Mssql(native) = &mut **context else { panic!("SQL Server") };
        native.request = Some(MssqlRequestExecution {
            transaction_id: None,
            nest_level: None,
            statement_handle: None,
            statement_context: None,
            plan_hash: Some("FEDCBA9876543210".into()),
            plan_handle: None,
            query_memory: None,
        });
    });
    let focus =
        SourceReadFocus::from_followup_input(QUESTION, &seen.episode, &seen.work_source, &seen.work_ref, &seen.work);
    let focus = focus.unwrap().unwrap();
    let asked = seen.episode.enroll_source_read(focus.clone()).unwrap();
    (seen, focus, asked)
}

/// The incident after its own read, which saw one operator of the plan at work.
fn answered((seen, focus, asked): &(Fixture, SourceReadFocus, DiagnosticEpisode)) -> DiagnosticEpisode {
    let roster = culprit_portable_roster::builtin_roster();
    let context = NativeReadContext {
        target: focus.target.clone(),
        partition: seen.basis_source.partition.clone(),
        observed_from: "2020-01-01T12:00:03Z".into(),
        observed_until: "2020-01-01T12:00:04Z".into(),
        database_writable: Some(true),
    };
    let TelemetryRecord::Operational(row) = &seen.work.record else { panic!("current work") };
    let Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CurrentRequestWork(row))) =
        row.body.engine_fact()
    else {
        panic!("current work")
    };
    let mut work = row.work.clone();
    work.checked_until = READ_AT.into();
    let MssqlCurrentRequestPlan::Observed { observed_from, observed_until, .. } = &mut work.current_plan else {
        panic!("a plan")
    };
    (*observed_from, *observed_until) = (READ_AT.into(), READ_AT.into());
    let point = MssqlCurrentExecutionProfilePoint {
        context: context.clone(),
        focus: Box::new(focus.prerequisite.stored_request().unwrap().clone()),
        observed_at: READ_AT.into(),
        checked_until: READ_AT.into(),
        binding: FocusedRequestBinding::Matched,
        membership: FocusedRequestMembership::Observed,
        statement: row.statement.clone(),
        work: Some(work),
        workers: MssqlSelectedWorkers::PermissionDenied,
        profiles: MssqlExecutionProfiles::Observed {
            observed_from: READ_AT.into(),
            observed_until: READ_AT.into(),
            rows: vec![MssqlOperatorThreadProfile {
                node_id: 0,
                thread_id: 0,
                task_address: None,
                physical_operator: "Table Scan".into(),
                counters: Default::default(),
                open_ticks: None,
                close_ticks: None,
                database_id: None,
                object_id: None,
                index_id: None,
            }],
            limited: false,
            operators: MssqlExecutionOperators::Unavailable {
                reason: MssqlExecutionOperatorsUnavailable::PlanUnavailable,
            },
        },
        relational_inputs: None,
    };
    let source = CollectionDescription {
        target: focus.target.clone(),
        partition: SourcePartition::Target,
        source: CURRENT_EXECUTION_PROFILE_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentExecutionProfile)),
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(CURRENT_EXECUTION_PROFILE_SOURCE.into(), 1)],
            },
            QUESTION,
            focus.key().unwrap(),
            Box::new(context),
        ),
    };
    let row = crate::Observation::sample(
        CURRENT_EXECUTION_PROFILE_SOURCE,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::MssqlFact::MssqlCurrentExecutionProfile(Box::new(point)).into()),
    );
    let engine = crate::test_support::engine(&roster, &source.target.engine());
    let read = capture("live-plan", "3");
    let row = ExportedRecord::new_in(&source, &read, TelemetryRecord::Operational(row), engine).unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &digest(b"live-plan"), &row, 0).unwrap();
    let read = DiagnosticCaptureRef {
        capture: read,
        source_scope_id: source.captured_range().unwrap().scope_id,
        manifest_sha256: digest(b"live-plan").into(),
    };
    let answer =
        focus.answer_from_originals(&seen.basis_source, &seen.basis, &source, &read, &[(&reference, &row)]).unwrap();
    let reading = asked.transition_source_read(focus, SourceReadStageState::Collecting).unwrap();
    reading.transition_source_read(focus, SourceReadStageState::Answered { answer: Box::new(answer) }).unwrap()
}

/// Otherwise an incident would show the operators of a plan that nobody saw on its server, or that a damaged copy of an
/// incident claims to have seen.
#[test]
fn an_incident_takes_an_answer_only_from_a_sound_one_of_the_same_scope() {
    let ((_, _, waiting), first) = (session("43"), session("42"));
    let asked = answered(&first);
    let took_over = waiting.answered_by(&asked).unwrap().expect("the same statement with the same plan");
    assert!(took_over.only_took_over_answers(&waiting));

    let mut elsewhere = asked.clone();
    elsewhere.scope.population = DiagnosticPopulation::Activity { population: ActivityPopulation::ClientBackends };
    let mut damaged = asked.clone();
    damaged.last_seen_at = UtcInstant::parse("2020-01-01T11:00:00Z").unwrap();
    assert!(!damaged.is_valid(), "it was seen last before it began");
    for (other, why) in [(elsewhere, "another scope"), (damaged, "damaged")] {
        assert_eq!(waiting.answered_by(&other).unwrap(), None, "{why}");
    }
    // Its report names the session that an answer comes from only if another incident had asked.
    let itself_before = &first.2;
    assert_eq!(itself_before.answered_by(&asked).unwrap(), None, "it answers nothing for itself");
}
