use crate::telemetry::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION,
    DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticFocusPlan, DiagnosticOriginalRow, DiagnosticReport,
    DiagnosticRevision, DiagnosticSignal, ExportedRecord, FocusedRequestResult, ObjectDefinitionFact,
    ObjectDefinitionRecord, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, SourceReadAnswer,
    SourceReadExecutionScope, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion, SourceReadStageState,
    StateSnapshotDescription, analyze_diagnostic_current_request_work,
};
use crate::telemetry::{MssqlAnswer, MssqlPrerequisite, TelemetryRecord};
use culprit_model::Counter;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, CaptureIdentity, CaptureRevision, NativeActivityIdentity, SourceContinuity,
    StateSourceCoverage,
};
use culprit_model::{MeasurementScope, coverage::SourceState, identity::DatabaseIdentity};
use culprit_model::{
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    workload::StatementOrigin,
};
use culprit_mssql::source_read::relational_input::{
    RelationalInputAnswer, RelationalInputGap, RelationalInputSelection,
};
use culprit_mssql::{
    plan_cache::{
        definitions::{MssqlCachedPayload, MssqlRetainedPlanDefinition},
        runtime::CachedStatementContext,
    },
    request_work::{
        mssql_request_statement_identity,
        original::{MssqlCurrentRequestPlan, MssqlCurrentRequestWork, MssqlCurrentRequestWorkObservation},
    },
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;
use culprit_protocol::{
    ActivityCondition, ActivityPopulation, ActivitySnapshotDescription, DiagnosticAnalysisStatus, SourceReadHeader,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
use culprit_protocol::{
    CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, SourcePartition,
};

pub(super) struct Fixture {
    pub(super) basis_source: CollectionDescription,
    pub(super) basis: ExportedRecord,
    pub(super) work_source: CollectionDescription,
    pub(super) work: ExportedRecord,
    pub(super) work_ref: DiagnosticEvidenceRef,
    focus: SourceReadFocus,
    pub(super) episode: DiagnosticEpisode,
}
pub(super) fn capture(id: &str, sequence: &str) -> CaptureIdentity {
    CaptureIdentity {
        observation_id: id.into(),
        revision: Some(CaptureRevision {
            outbox_id: "owned-relational-outbox".into(),
            owner_epoch: "1".into(),
            sequence: sequence.into(),
        }),
    }
}
fn cache() -> CachedStatementContext {
    CachedStatementContext {
        identity: CachedStatementIdentity {
            twin: 0,
            plan_handle: "0xCCDD".into(),
            sql_handle: "0xAABB".into(),
            statement_start_bytes: 0,
            statement_end_bytes: -1,
            created_without_offset: "2020-01-01T11:59:00.0030000".into(),
            plan_generation: "9007199254740993".into(),
        },
        database_id: 7,
        query_hash: None,
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        source_text_bytes: None,
        source_text_complete: false,
    }
}
fn fixture() -> Fixture {
    fixture_with_updateability(true)
}
fn fixture_with_updateability(database_writable: bool) -> Fixture {
    fixture_with(database_writable, |_| ())
}
pub(super) fn fixture_with(database_writable: bool, change: impl FnOnce(&mut ActivityObservation)) -> Fixture {
    fixture_seen(Some(database_writable), None, change)
}
/// The poll of one database names its `role`. That of a whole server names none, and then only the answer about the work
/// of the request can say whether its database takes writes.
pub(super) fn fixture_polled(role: Option<bool>, answered: Option<bool>) -> Fixture {
    fixture_seen(role, answered, |_| ())
}
fn fixture_seen(role: Option<bool>, answered: Option<bool>, change: impl FnOnce(&mut ActivityObservation)) -> Fixture {
    let roster = culprit_portable_roster::builtin_roster();
    let mut context = crate::telemetry::native_read_context::tests::read_context();
    context.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "sample", "owned.invalid", 1433, None)
            .into();
    context.observed_from = "2020-01-01T12:00:00Z".into();
    context.observed_until = context.observed_from.clone();
    context.database_writable = role;
    let (scope, seen_in, population) = if role.is_some() {
        let population = ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers;
        (MeasurementScope::Database, ActivityScopeBasis::RequestDatabase, population)
    } else {
        let SourcePartition::InstanceLocal { member: Some(server), .. } = &context.partition else { panic!() };
        context.target = CollectionTarget::Shared(server.clone());
        let population = ActivityPopulation::UserSessionsCurrentRequestsAndBlockers;
        (MeasurementScope::Server, ActivityScopeBasis::InstanceMember, population)
    };
    let mut actor = crate::telemetry::activity::tests::request("42");
    actor.key = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T10:00:00.0030000".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "2020-01-01T11:59:00.0030000".into() }),
        transaction: None,
    };
    actor.statement_identity = mssql_request_statement_identity("AABB", 0, -1, 7);
    actor.database = Some("sample".into());
    actor.scope = seen_in;
    actor.wait = None;
    actor.idle = false;
    actor.state = "running".into();
    actor.elapsed_ms = Some(Counter::new(420_000));
    change(&mut actor);
    let basis_source = CollectionDescription {
        target: context.target.clone(),
        partition: context.partition.clone(),
        source: crate::source_id::SESSIONS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            at: context.observed_until.clone(),
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            epoch: context.partition.native_epoch().map(str::to_owned),
            database_writable: role,
            scope,
            population,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::collected(crate::source_id::SESSIONS.into(), 1),
        }),
    };
    let basis = ExportedRecord::new_in(
        &basis_source,
        &capture("adverse-original", "1"),
        TelemetryRecord::Activity(Box::new(actor.clone())),
        crate::test_support::engine(&roster, &basis_source.target.engine()),
    )
    .unwrap();
    let basis_ref =
        DiagnosticEvidenceRef::from_export(&basis_source, &digest(b"adverse-original-manifest"), &basis, 0).unwrap();
    let request = ActivityRequestFocus {
        parent: basis_ref.clone(),
        target: basis_source.target.clone(),
        partition: basis_source.partition.clone(),
        source: basis_source.source.clone(),
        database_writable: role,
        epoch: Some(basis_source.partition.native_epoch().unwrap().into()),
        original_observed_at: context.observed_until,
        statement_identity: actor.statement_identity.clone(),
        original: actor.clone(),
    };
    let point = MssqlCurrentRequestWorkObservation {
        observed_at: "2020-01-01T12:00:01.1Z".into(),
        actor: actor.key.clone(),
        database: "sample".into(),
        scope: seen_in,
        statement_identity: request.statement_identity.clone().unwrap(),
        statement: actor.statement.clone(),
        work: Box::new(MssqlCurrentRequestWork {
            native_database_id: 7,
            database_writable: answered,
            checked_until: "2020-01-01T12:00:01.6Z".into(),
            elapsed_ms: Some(120000),
            cpu_ms: Some(0),
            reads: Some(Counter::new(0)),
            writes: Some(Counter::new(0)),
            logical_reads: None,
            rows_returned: None,
            request_plan: Some(
                culprit_mssql_portable::Handle::from("CCDD").identity("sys.dm_exec_requests.plan_handle"),
            ),
            current_plan: MssqlCurrentRequestPlan::Observed {
                observed_from: "2020-01-01T12:00:01.2Z".into(),
                observed_until: "2020-01-01T12:00:01.4Z".into(),
                context: Box::new(cache()),
                plan: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            },
        }),
    };
    let work_source = CollectionDescription {
        target: basis_source.target.clone(),
        partition: basis_source.partition.clone(),
        source: culprit_mssql::read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::focused_request(
            StateSnapshotDescription {
                dataset: SnapshotDataset::CurrentRequestWork,
                observed_from: "2020-01-01T12:00:01Z".into(),
                observed_until: "2020-01-01T12:00:02Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(
                    culprit_mssql::read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id.into(),
                    1,
                )],
            },
            Box::new(FocusedRequestResult {
                focus: Some(Box::new(request)),
                database_writable: role,
                binding: FocusedRequestBinding::Matched,
                membership: FocusedRequestMembership::Observed,
            }),
        ),
    };
    let work = ExportedRecord::new_in(
        &work_source,
        &capture("current-native-point", "2"),
        TelemetryRecord::Operational(
            crate::Observation::checked_engine_sample(
                work_source.source.clone(),
                point.key().unwrap(),
                crate::facts::MssqlFact::CurrentRequestWork(Box::new(point)),
            )
            .unwrap(),
        ),
        crate::test_support::engine(&roster, &work_source.target.engine()),
    )
    .unwrap();
    let work_ref =
        DiagnosticEvidenceRef::from_export(&work_source, &digest(b"current-native-manifest"), &work, 0).unwrap();
    let mut episode = DiagnosticEpisode::start(
        basis_source.diagnostic_scope().unwrap(),
        DiagnosticSignal::Activity {
            key: actor.key,
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        culprit_model::UtcInstant::parse("2020-01-01T12:00:00Z").unwrap(),
        basis_ref,
    )
    .unwrap();
    episode.analysis = DiagnosticAnalysisStatus::Analyzed;
    episode.report = Some(DiagnosticReport::CurrentRequestWork { observation: work_ref.clone() });
    assert!(episode.is_valid());
    let focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
        &episode,
        &work_source,
        &work_ref,
        &work,
    )
    .unwrap()
    .unwrap();
    Fixture { basis_source, basis, work_source, work, work_ref, focus, episode }
}
fn result(
    f: &Fixture,
    generation: Option<&str>,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ExportedRecord)>) {
    let roster = culprit_portable_roster::builtin_roster();
    let context = NativeReadContext {
        target: f.focus.target.clone(),
        partition: f.basis_source.partition.clone(),
        observed_from: "2020-01-01T12:00:03Z".into(),
        observed_until: "2020-01-01T12:00:04Z".into(),
        database_writable: Some(true),
    };
    let source = CollectionDescription {
        target: f.focus.target.clone(),
        partition: SourcePartition::Target,
        source: "retained-plans-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::RetainedPlans,
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: u32::from(generation.is_some()),
                sources: vec![StateSourceCoverage::observed(
                    culprit_mssql::plan_capture::cache::RETAINED_PLANS_SOURCE.into(),
                    u32::from(generation.is_some()),
                    false,
                )],
            },
            SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
            f.focus.key().unwrap(),
            Box::new(context),
        ),
    };
    let capture = capture("selected-retained-original", "3");
    let rows = generation
        .map(|generation| {
            let mut context = cache();
            context.identity.plan_generation = generation.into();
            let missing = MssqlCachedPayload {
                source_utf16_bytes: None,
                native_sha256: None,
                payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            };
            let definition = MssqlRetainedPlanDefinition {
                context,
                statement: missing.clone(),
                module_parameters: None,
                current_type_schema: None,
                relational_input_proof: None,
                parameter_context_proof: None,
                statement_executions: Some(Counter::new(0)),
                last_start_without_offset: None,
                database_last_query_plan_stats: None,
                batch_plan: missing,
            };
            let record = TelemetryRecord::ObjectDefinition(
                ObjectDefinitionRecord::new(
                    culprit_mssql::plan_capture::cache::RETAINED_PLANS_SOURCE.into(),
                    ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlRetainedPlan(Box::new(definition)),
                    )),
                )
                .unwrap(),
            );
            let row = ExportedRecord::new_in(
                &source,
                &capture,
                record,
                crate::test_support::engine(&roster, &source.target.engine()),
            )
            .unwrap();
            let reference =
                DiagnosticEvidenceRef::from_export(&source, &digest(b"retained-result-manifest"), &row, 0).unwrap();
            vec![(reference, row)]
        })
        .unwrap_or_default();
    let parent = DiagnosticCaptureRef {
        capture,
        source_scope_id: source.captured_range().unwrap().scope_id,
        manifest_sha256: digest(b"retained-result-manifest").into(),
    };
    (source, parent, rows)
}
fn answer(f: &Fixture, generation: Option<&str>) -> RelationalInputAnswer {
    let (source, capture, rows) = result(f, generation);
    let SourceReadAnswer::Mssql(MssqlAnswer::RelationalInputs(answer)) = f
        .focus
        .answer_from_originals(
            &f.basis_source,
            &f.basis,
            &source,
            &capture,
            &rows.iter().map(|(reference, row)| (reference, row)).collect::<Vec<_>>(),
        )
        .unwrap()
    else {
        panic!("expected RelationalInputs")
    };
    *answer
}
#[test]
fn adverse_original_and_exact_current_plan_share_local_scope_without_manufactured_global_incarnation() {
    let f = fixture();
    assert!(f.focus.target.database().unwrap().incarnation.is_none());
    assert!(f.focus.matches_prerequisite_input(
        &f.basis_source,
        &f.basis,
        &f.work_source,
        &[DiagnosticOriginalRow { reference: &f.work_ref, record: &f.work.record }]
    ));
    let execution =
        SourceReadExecutionScope::from_context(f.focus.question, &f.basis_source.activity_read_context().unwrap())
            .unwrap();
    assert!(matches!(execution, SourceReadExecutionScope::Local(_)));
    assert!(f.focus.matches_basis(&f.basis_source, &f.basis, &execution));
}
fn later_current_work_parent(f: &mut Fixture) -> (CollectionDescription, ExportedRecord, DiagnosticEvidenceRef) {
    let roster = culprit_portable_roster::builtin_roster();
    let mut later_source = f.basis_source.clone();
    let SourceObservation::Activity { snapshot, header: None, scope: None } = &mut later_source.observation else {
        panic!()
    };
    snapshot.at = "2020-01-01T12:00:00.5Z".into();
    snapshot.observed_from = snapshot.at.clone();
    snapshot.observed_until = snapshot.at.clone();
    let later = ExportedRecord::new_in(
        &later_source,
        &capture("later-adverse-original", "2"),
        f.basis.record.clone(),
        crate::test_support::engine(&roster, &later_source.target.engine()),
    )
    .unwrap();
    let selected =
        DiagnosticEvidenceRef::from_export(&later_source, &digest(b"later-adverse-original-manifest"), &later, 0)
            .unwrap();
    let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::FocusedRequest { result }), .. } =
        &mut f.work_source.observation
    else {
        panic!()
    };
    let request = result.focus.as_mut().unwrap();
    request.parent = selected.clone();
    request.original_observed_at = "2020-01-01T12:00:00.5Z".into();
    f.work = ExportedRecord::new_in(
        &f.work_source,
        &capture("current-native-point", "3"),
        f.work.record.clone(),
        crate::test_support::engine(&roster, &f.work_source.target.engine()),
    )
    .unwrap();
    f.work_ref =
        DiagnosticEvidenceRef::from_export(&f.work_source, &digest(b"later-current-native-manifest"), &f.work, 0)
            .unwrap();
    f.episode.latest = selected.clone();
    f.episode.last_seen_at = culprit_model::UtcInstant::parse("2020-01-01T12:00:00.5Z").unwrap();
    f.episode.report = Some(DiagnosticReport::CurrentRequestWork { observation: f.work_ref.clone() });
    assert!(f.episode.is_valid());
    (later_source, later, selected)
}
#[test]
fn later_authenticated_current_work_parent_is_the_basis_while_the_first_observation_and_exact_proof_stay_immutable() {
    let mut f = fixture();
    let first = f.episode.first.clone();
    let (later_source, later, selected) = later_current_work_parent(&mut f);
    assert_ne!(selected, first);
    assert_eq!(selected.source_scope_id, first.source_scope_id);
    let focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
        &f.episode,
        &f.work_source,
        &f.work_ref,
        &f.work,
    )
    .unwrap()
    .unwrap();
    assert_eq!(focus.basis.as_ref(), &selected);
    assert!(focus.matches_prerequisite_input(
        &later_source,
        &later,
        &f.work_source,
        &[DiagnosticOriginalRow { reference: &f.work_ref, record: &f.work.record }]
    ));
    let mut substituted_first = focus.clone();
    *substituted_first.basis = first.clone();
    assert!(!substituted_first.matches_prerequisite_input(
        &f.basis_source,
        &f.basis,
        &f.work_source,
        &[DiagnosticOriginalRow { reference: &f.work_ref, record: &f.work.record }],
    ));
    let enrolled = f.episode.enroll_source_read(focus.clone()).unwrap();
    assert_eq!(enrolled.first, first);
    let revision = DiagnosticRevision::between(Some(&f.episode), enrolled, "2020-01-01T12:00:02Z").unwrap().unwrap();
    assert!(revision.inputs.contains(&selected));
    assert!(revision.referenced_evidence().unwrap().iter().any(|link| {
        link.role == culprit_protocol::DiagnosticAncestryRole::FirstObservation
            && matches!(link.target, culprit_protocol::DiagnosticAncestryTarget::Record(value)
                if value == &first)
    }));
    assert!(revision.referenced_evidence().unwrap().iter().any(|link| {
        link.role == culprit_protocol::DiagnosticAncestryRole::SourceBasis
            && matches!(link.target, culprit_protocol::DiagnosticAncestryTarget::Record(value)
                if value == &selected)
    }));
    let mut foreign_scope = focus;
    foreign_scope.basis.source_scope_id = digest(b"foreign-native-source-scope");
    assert!(f.episode.enroll_source_read(foreign_scope).is_err());
}
#[test]
fn type_or_cached_plan_without_adverse_original_and_complete_current_binding_cannot_enroll() {
    let mut f = fixture();
    f.episode.report = None;
    f.episode.analysis = DiagnosticAnalysisStatus::Pending;
    assert!(
        SourceReadFocus::from_followup_input(
            SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
            &f.episode,
            &f.work_source,
            &f.work_ref,
            &f.work
        )
        .unwrap()
        .is_none()
    );
    let f = fixture();
    let mut source = f.work_source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.sources[0].state = SourceState::Partial;
    snapshot.sources[0].complete_scope = false;
    assert!(
        SourceReadFocus::from_followup_input(
            SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
            &f.episode,
            &source,
            &f.work_ref,
            &f.work
        )
        .unwrap()
        .is_none()
    );
}
#[test]
fn detached_relational_input_requires_one_current_work_row_and_the_selected_cache_receipt() {
    let selected = answer(&fixture(), Some("9007199254740993"));
    assert!(selected.is_valid());
    let mut changed = selected.clone();
    changed.work.row_ordinal = 1;
    assert!(!changed.is_valid());
    for defect in ["source", "identity", "ordinal"] {
        let mut changed = selected.clone();
        let RelationalInputSelection::Observed { observation, .. } = &mut changed.selection else { panic!() };
        let culprit_protocol::NativeRecordIdentity::ObjectDefinition { source, key } = &mut observation.native_key
        else {
            panic!()
        };
        match defect {
            "source" => *source = "other-definition".into(),
            "identity" => *key = digest(b"another-retained-cache"),
            _ => observation.row_ordinal = 1,
        }
        assert!(observation.is_valid());
        assert!(!changed.is_valid(), "{defect}");
    }
}

#[test]
fn an_archive_gap_cannot_turn_a_declared_plan_into_an_empty_response() {
    let f = fixture();
    let context = f.basis_source.source_read_context().unwrap();
    let (source, capture, _) = result(&f, Some("9007199254740993"));
    assert!(f.focus.response_rows(context.clone(), &source, &capture, &[], true).is_err());
    let partial = f.focus.response_rows(context.clone(), &source, &capture, &[], false).unwrap();
    assert!(partial.rows.missing_singleton());
    assert!(partial.rows.optional_record().is_err());

    let (empty, mut capture, _) = result(&f, None);
    let response = f.focus.response_rows(context.clone(), &empty, &capture, &[], true).unwrap();
    assert!(!response.rows.missing_singleton());
    assert!(response.rows.optional_record().unwrap().is_none());

    capture.source_scope_id = digest(b"another-empty-read");
    assert!(f.focus.response_rows(context, &empty, &capture, &[], false).is_err());
}

#[test]
fn retained_plan_answer_checks_the_supplied_export_envelope() {
    let f = fixture();
    let (source, capture, rows) = result(&f, Some("9007199254740993"));
    let (reference, row) = &rows[0];
    let admit = |candidate: &ExportedRecord| {
        f.focus.answer_from_originals(&f.basis_source, &f.basis, &source, &capture, &[(reference, candidate)])
    };
    assert!(matches!(admit(row), Ok(SourceReadAnswer::Mssql(MssqlAnswer::RelationalInputs(_)))));
    let mut foreign = row.clone();
    foreign.batch_id = culprit_model::plan::digest(b"foreign-plan-batch");
    assert!(admit(&foreign).is_err());
    let mut missing = row.clone();
    missing.record_id = None;
    assert!(admit(&missing).is_err());
}

#[test]
fn selected_unavailable_body_remains_answered_context_without_runtime_or_harm_claims() {
    let f = fixture();
    let answer = answer(&f, Some("9007199254740993"));
    assert!(matches!(
        answer.selection,
        RelationalInputSelection::Observed { input_proof: None, retained_plan_available: false, .. }
    ));
    assert_eq!(answer.unresolved, RelationalInputGap::ALL);
    assert_eq!(answer.references().count(), 3);
    let stored: RelationalInputAnswer = serde_json::from_slice(&serde_json::to_vec(&answer).unwrap()).unwrap();
    assert_eq!(stored, answer);
    assert!(stored.is_valid());
    let mut foreign = f.focus.clone();
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentRequestPlan { context, .. }) =
        &mut foreign.prerequisite
    else {
        panic!()
    };
    context.identity.plan_generation = "2".into();
    assert!(!SourceReadAnswer::Mssql(MssqlAnswer::RelationalInputs(Box::new(answer))).matches_focus(&foreign));
}
#[test]
fn relational_input_history_distinguishes_unavailable_absent_and_replaced_plans() {
    use culprit_model::message;
    let f = fixture();
    for (generation, expected) in [
        (Some("9007199254740993"), message!("view.relational_input_question.plan_unavailable")),
        (None, message!("view.relational_input_question.not_observed")),
        (Some("2"), message!("view.relational_input_question.changed")),
    ] {
        let answer = answer(&f, generation);
        let reasons = answer.incident_history_words();
        assert_eq!(reasons[0], expected);
        assert_eq!(reasons[2], message!("view.relational_input_question.execution_limit"));
        assert_eq!(
            reasons[3..],
            [
                message!("view.relational_input_question.gap.plan"),
                message!("view.relational_input_question.gap.values"),
                message!("view.relational_input_question.gap.rows"),
                message!("view.relational_input_question.gap.work"),
                message!("view.relational_input_question.gap.waits"),
                message!("view.relational_input_question.gap.statistics")
            ]
        );
    }
}

#[test]
fn a_plan_answers_for_its_statement_whatever_number_the_statement_had_among_its_look_alikes() {
    let mut second = answer(&fixture(), Some("9007199254740993"));
    second.current_cache.identity.twin = 1;
    assert!(second.is_valid(), "the retained read has the statement alone");
    let mut another = second.clone();
    another.current_cache.identity.plan_generation = "2".into();
    assert!(!another.is_valid());
}

#[test]
fn completed_absence_and_changed_incarnation_are_distinct_and_neither_substitutes_originals() {
    let f = fixture();
    assert!(matches!(answer(&f, None).selection, RelationalInputSelection::NotObserved));
    assert!(matches!(answer(&f, Some("2")).selection, RelationalInputSelection::IncarnationChanged));
    let (mut source, capture, rows) = result(&f, Some("9007199254740993"));
    let SourceObservation::Snapshot {
        header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { execution, .. })),
        ..
    } = &mut source.observation
    else {
        panic!()
    };
    execution.observed_from = "2020-01-01T11:00:00Z".into();
    assert!(
        f.focus
            .answer_from_originals(
                &f.basis_source,
                &f.basis,
                &source,
                &capture,
                &rows.iter().map(|(reference, row)| (reference, row)).collect::<Vec<_>>()
            )
            .is_err()
    );
}

#[test]
fn readonly_long_running_primary_completion_preserves_its_exact_independent_child() {
    let f = fixture_with_updateability(false);
    assert!(f.basis_source.target.database().unwrap().incarnation.is_none());
    let mut before = f
        .episode
        .enroll_source_read(f.focus.clone())
        .unwrap()
        .transition_source_read(
            &f.focus,
            SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::CostUnqualified },
        )
        .unwrap();
    before.analysis = DiagnosticAnalysisStatus::Deferred;
    before.issue = Some(DiagnosticAnalysisIssue::PolicyChanged);
    let TelemetryRecord::Activity(actor) = &f.basis.record else { panic!() };
    let DiagnosticFocusPlan::Ready(primary) = before.plan_focus(&f.basis_source, actor, &before.first).unwrap() else {
        panic!("an unqualified child cannot hide an eligible readonly primary question")
    };
    assert!(before.needs_question(&primary));
    assert_eq!(primary.activity_participant().unwrap().database_writable, Some(false));
    let checkpoint = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: f.basis_source.target.clone(),
        input: before.first.capture_ref(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![before.clone()],
    };
    let update = analyze_diagnostic_current_request_work(
        &f.work_source,
        &f.work_ref.capture_ref(),
        &[DiagnosticOriginalRow { reference: &f.work_ref, record: &f.work.record }],
        &checkpoint,
        "2020-01-01T12:00:02Z",
        None,
    )
    .unwrap();
    let [revision] = update.revisions.as_slice() else { panic!("one genuine primary completion") };
    let after = &revision.episode;
    assert_eq!(after.analysis, DiagnosticAnalysisStatus::Analyzed);
    assert!(after.issue.is_none());
    assert_eq!(after.source_reads, before.source_reads);
    assert_eq!(after.first, before.first);
    assert_eq!(after.report, before.report);
    assert_eq!(after.lifecycle, before.lifecycle);
    assert!(!after.needs_question(&primary));
    assert!(after.has_owed_question(), "only the explicitly deferred child remains owed");
}

#[test]
fn readonly_original_can_nominate_recovery_context_before_any_primary_result_without_borrowing_role_or_member() {
    let roster = culprit_portable_roster::builtin_roster();
    let f = fixture_with_updateability(false);
    let original = DiagnosticEpisode::start(
        f.basis_source.diagnostic_scope().unwrap(),
        f.episode.signal.clone(),
        f.episode.first_seen_at.clone(),
        f.episode.first.clone(),
    )
    .unwrap();
    assert!(original.report.is_none());
    let question = SourceReadQuestion::ReadableSecondaryRecovery;
    let focus = SourceReadFocus::from_followup_input(question, &original, &f.basis_source, &original.first, &f.basis)
        .unwrap()
        .unwrap();
    assert!(
        focus.prerequisite.observation().is_none(),
        "the original Activity basis is not an independent operational prerequisite"
    );
    assert!(focus.references().any(|reference| reference == &original.first));
    let context = f.basis_source.source_read_context().unwrap();
    let execution = SourceReadExecutionScope::from_context(question, &context).unwrap();
    assert!(matches!(execution, SourceReadExecutionScope::Local(_)));
    assert!(execution.target().database().unwrap().incarnation.is_none());
    assert!(focus.matches_basis(&f.basis_source, &f.basis, &execution));
    let enrolled = original
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(
            &focus,
            SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::CostUnqualified },
        )
        .unwrap();
    let TelemetryRecord::Activity(actor) = &f.basis.record else { panic!() };
    let DiagnosticFocusPlan::Ready(primary) = enrolled.plan_focus(&f.basis_source, actor, &original.first).unwrap()
    else {
        panic!("a source question cannot hide the unperformed native primary")
    };
    assert!(enrolled.needs_question(&primary));
    let checkpoint = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: f.basis_source.target.clone(),
        input: original.first.capture_ref(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![enrolled.clone()],
    };
    let update = analyze_diagnostic_current_request_work(
        &f.work_source,
        &f.work_ref.capture_ref(),
        &[DiagnosticOriginalRow { reference: &f.work_ref, record: &f.work.record }],
        &checkpoint,
        "2020-01-01T12:00:02Z",
        None,
    )
    .unwrap();
    assert_eq!(update.revisions.len(), 1);
    assert_eq!(update.revisions[0].episode.source_reads, enrolled.source_reads);
    assert!(matches!(update.revisions[0].episode.report, Some(DiagnosticReport::CurrentRequestWork { .. })));
    for missing in ["writable", "role", "member", "epoch"] {
        let mut source = f.basis_source.clone();
        match missing {
            "writable" | "role" => {
                let SourceObservation::Activity { snapshot: frame, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                frame.database_writable = if missing == "writable" { Some(true) } else { None };
            }
            "member" => {
                let SourcePartition::InstanceLocal { member, .. } = &mut source.partition else { panic!() };
                *member = None;
            }
            _ => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!() };
                *epoch = None;
                let SourceObservation::Activity { snapshot: frame, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                frame.epoch = None;
            }
        }
        if matches!(missing, "member" | "epoch") {
            let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut source.observation
            else {
                panic!()
            };
            frame.coverage = StateSourceCoverage::observed(source.source.clone(), frame.observations, false);
        }
        let row = ExportedRecord::new_in(
            &source,
            &f.basis.capture,
            f.basis.record.clone(),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
        .unwrap();
        let reference = DiagnosticEvidenceRef::from_export(
            &source,
            &digest(format!("missing-native-{missing}").as_bytes()),
            &row,
            0,
        )
        .unwrap();
        let episode = DiagnosticEpisode::start(
            source.diagnostic_scope().unwrap(),
            original.signal.clone(),
            original.first_seen_at.clone(),
            reference.clone(),
        )
        .unwrap();
        assert!(
            SourceReadFocus::from_followup_input(question, &episode, &source, &reference, &row).unwrap().is_none(),
            "{missing}"
        );
    }
    for defect in ["member", "epoch", "role"] {
        let mut other = context.clone();
        match defect {
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut other.partition else {
                    panic!()
                };
                member.native.id = "foreign".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut other.partition else { panic!() };
                *epoch = Some("different-process-or-recovery".into());
            }
            _ => other.database_writable = Some(true),
        }
        if let Ok(foreign) = SourceReadExecutionScope::from_context(question, &other) {
            assert!(!focus.matches_basis(&f.basis_source, &f.basis, &foreign), "{defect}");
        }
    }
}

#[test]
fn catalog_refusal_refresh_preserves_exact_readonly_primary_and_child_owners_without_starting_work() {
    let f = fixture_with_updateability(false);
    let original = DiagnosticEpisode::start(
        f.basis_source.diagnostic_scope().unwrap(),
        f.episode.signal.clone(),
        f.episode.first_seen_at.clone(),
        f.episode.first.clone(),
    )
    .unwrap();
    let question = SourceReadQuestion::ReadableSecondaryRecovery;
    let focus = SourceReadFocus::from_followup_input(question, &original, &f.basis_source, &original.first, &f.basis)
        .unwrap()
        .unwrap();
    let before = original
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(
            &focus,
            SourceReadStageState::Deferred {
                issue: DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped: None },
            },
        )
        .unwrap();
    let mut next = before
        .transition_source_read(
            &focus,
            SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::CostUnqualified },
        )
        .unwrap();
    next.analysis = DiagnosticAnalysisStatus::Deferred;
    next.issue = Some(DiagnosticAnalysisIssue::CostUnqualified);
    let revision = DiagnosticRevision::between(Some(&before), next.clone(), "2020-01-01T12:00:01Z").unwrap().unwrap();
    assert_eq!(revision.episode.first, before.first);
    assert_eq!(revision.episode.signal, before.signal);
    assert_eq!(revision.episode.report, before.report);
    assert_eq!(revision.episode.source_reads.get(question).unwrap().focus, focus);
    assert!(revision.episode.has_owed_question());
    let mut collecting = before.transition_source_read(&focus, SourceReadStageState::Collecting).unwrap();
    collecting.analysis = next.analysis;
    collecting.issue = next.issue.clone();
    assert!(DiagnosticRevision::between(Some(&before), collecting, "2020-01-01T12:00:01Z").is_err());
    let mut completed = next;
    completed.analysis = DiagnosticAnalysisStatus::Analyzed;
    completed.issue = None;
    completed.report = Some(DiagnosticReport::CurrentRequestWork { observation: f.work_ref });
    assert!(DiagnosticRevision::between(Some(&before), completed, "2020-01-01T12:00:02Z").is_err());
}

#[test]
fn catalog_refresh_cannot_rewrite_completed_partial_primary_or_an_actual_answer_transition() {
    let f = fixture();
    let mut before = f
        .episode
        .enroll_source_read(f.focus.clone())
        .unwrap()
        .transition_source_read(&f.focus, SourceReadStageState::Collecting)
        .unwrap();
    before.analysis = DiagnosticAnalysisStatus::Partial;
    assert!(before.is_valid());
    let answer = answer(&f, None);
    let mut next = before
        .transition_source_read(
            &f.focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::RelationalInputs(Box::new(answer)))),
            },
        )
        .unwrap();
    next.analysis = DiagnosticAnalysisStatus::Deferred;
    next.issue = Some(DiagnosticAnalysisIssue::CostUnqualified);
    assert!(DiagnosticRevision::between(Some(&before), next, "2020-01-01T12:00:04Z").is_err());
}
