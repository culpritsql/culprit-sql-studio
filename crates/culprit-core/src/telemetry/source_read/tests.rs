use super::{
    ActivityRequestFocus, CollectionDescription, CollectionTarget, DiagnosticEvidenceRef, ExportedRecord,
    NativeReadContext, SourceReadExecutionScope, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion,
    SourceReadStage, SourceReadStageState, SourceReadStages, TelemetryRecord,
};
use crate::telemetry::DiagnosticFocusPlan;
use crate::telemetry::DiagnosticOriginalRow;
use crate::telemetry::EngineDiagnosis;
use crate::telemetry::MssqlPrerequisite;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    ActivityCompilationAdmissionFocusResult, ActivitySessionContext, ActivityWait, CollectionRequest,
    CollectionSelection, CompilerWaiterObservation, DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent,
    DiagnosticRecoveryProof, DiagnosticReport, DiagnosticRevision, DiagnosticSignal, FocusedRecipeKind,
    PagedSnapshotDescription, ReadWorkMetrics, RecipeAdmission, RecipeCostReceipt, RecipeCostScope, RecipeDescriptor,
    RecipeSelector, SnapshotCaptureHeader, SnapshotDataset, SourceCompletion, SourceObservation,
    StateSnapshotDescription, TelemetryCollection,
};
use crate::telemetry::{EngineSignal, MssqlDiagnosticSignal, WaitingRequest};
use culprit_model::plan::digest;
use culprit_model::{
    CaptureIdentity, CaptureRevision, NativeIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
};
use culprit_model::{MeasurementScope, identity::DatabaseIdentity};
use culprit_model::{
    identity::SessionLifecycle,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_mssql::operations::compiler_receipts::CompilationAdmissionReport;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mssql_portable::reports::focus::{CompilationAdmissionMembership, FocusSourceState};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::ActivityWaitClass;
use culprit_protocol::LocalResourceReadScope;
use culprit_protocol::RecipePurpose;
use culprit_protocol::SourcePartition;
use culprit_protocol::recipes::{RecipeSubject, SharedTrigger};
use culprit_protocol::source_read::{ReadAuthority, ReadQuestion};
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, DiagnosticAnalysisStatus, DiagnosticLifecycle, ReadQueryMetrics,
    SourceReadHeader, collector_fleet::DiagnosticAnalysisIssue, own_followups::FollowupCause,
};
use culprit_protocol::{CollectionBudget, CollectionSubject, DiagnosticCaptureRef};
mod declared_reads;
mod log_rates;
mod query_compilation;
mod relational_input;
mod secondary_on_a_server;
mod shared_answers;
mod single_source;
mod starts;
mod tempdb_statements;
mod temporary;
mod transaction_metadata;

struct Original {
    source: CollectionDescription,
    row: ExportedRecord,
    focus: SourceReadFocus,
    execution: LocalResourceReadScope,
    episode: DiagnosticEpisode,
    prerequisite_source: CollectionDescription,
    prerequisite_references: Vec<DiagnosticEvidenceRef>,
    prerequisite_rows: Vec<ExportedRecord>,
}

fn original() -> Original {
    original_in_epoch(None)
}

fn original_in_epoch(epoch: Option<&str>) -> Original {
    let roster = culprit_portable_roster::builtin_roster();
    let mut context = super::super::native_read_context::tests::read_context();
    let mut database =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "sample", "owned.invalid", 1433, None);
    database.incarnation = Some("native-database-incarnation".into());
    context.target = database.into();
    if let Some(value) = epoch {
        let SourcePartition::InstanceLocal { epoch, .. } = &mut context.partition else { panic!() };
        *epoch = Some(value.into());
    }
    let execution = LocalResourceReadScope::from_context(&context).unwrap();
    let mut actor = super::super::activity::tests::request("42");
    actor.statement_identity = Some(NativeIdentity::new("original-native-statement"));
    actor.wait = Some(ActivityWait {
        class: Some(ActivityWaitClass::CompilationAdmission),
        native_type: Some("RESOURCE_SEMAPHORE_QUERY_COMPILE".into()),
        identified_resources: vec![],
        elapsed_ms: None,
        owners: vec![],
        resources: None,
    });
    let source = CollectionDescription {
        target: context.target.clone(),
        partition: context.partition.clone(),
        source: "original-activity".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            database_writable: context.database_writable,
            epoch: context.partition.native_epoch().map(str::to_owned),
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            at: context.observed_until.clone(),
            scope: MeasurementScope::Database,
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::observed("original-activity".into(), 1, true),
        }),
    };
    let capture = CaptureIdentity {
        observation_id: "original-compiler-wait".into(),
        revision: Some(CaptureRevision {
            outbox_id: "owned-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let row = ExportedRecord::new_in(
        &source,
        &capture,
        TelemetryRecord::Activity(Box::new(actor.clone())),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    let basis = DiagnosticEvidenceRef::from_export(&source, &digest(b"original-sealed-manifest"), &row, 0).unwrap();
    let mut episode =
        DiagnosticEpisode::start(
            source.diagnostic_scope().unwrap(),
            DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission(
                WaitingRequest { key: actor.key, statement_identity: actor.statement_identity, code: None },
            ))),
            culprit_model::UtcInstant::parse(&context.observed_until).unwrap(),
            basis.clone(),
        )
        .unwrap();
    // Independently retain the genuine focused waiter and native gateway answer. Neither becomes the
    // query-global history body or substitutes for the original Activity receipt.
    let TelemetryRecord::Activity(original_actor) = &row.record else { panic!() };
    let gateway = super::super::compiler_admission::tests::gateway("2", 3);
    let waiter = CompilerWaiterObservation {
        observed_at: "2020-01-01T12:00:02Z".into(),
        request: original_actor.as_ref().clone(),
    };
    let waiter = crate::Observation::sample(
        gateway.source.to_string(),
        waiter.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CompilerWaiter(
            Box::new(waiter),
        ))),
    );
    let result_source = CollectionDescription {
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
                records: 2,
                observed_from: "2020-01-01T12:00:02Z".into(),
                observed_until: "2020-01-01T12:00:02Z".into(),
                sources: vec![StateSourceCoverage::observed(gateway.source.to_string(), 2, false)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope {
                result: Box::new(ActivityCompilationAdmissionFocusResult {
                    focus: ActivityRequestFocus {
                        parent: basis.clone(),
                        target: source.target.clone(),
                        partition: source.partition.clone(),
                        database_writable: context.database_writable,
                        source: source.source.clone(),
                        epoch: Some(context.partition.native_epoch().unwrap().into()),
                        original_observed_at: context.observed_until.clone(),
                        original: original_actor.as_ref().clone(),
                        statement_identity: original_actor.statement_identity.clone(),
                    },
                    observed_from: "2020-01-01T12:00:02Z".into(),
                    observed_until: "2020-01-01T12:00:02Z".into(),
                    source: FocusSourceState::Matched,
                    membership: CompilationAdmissionMembership::Observed,
                    gateways: 1,
                    waiters: None,
                }),
            }),
        ),
        source: gateway.source.to_string(),
        ..source.clone()
    };
    let result_capture = CaptureIdentity { observation_id: "original-gateway-answer".into(), ..capture };
    let result_rows = [waiter, gateway]
        .into_iter()
        .map(|native| {
            ExportedRecord::new_in(
                &result_source,
                &result_capture,
                TelemetryRecord::Operational(native),
                crate::test_support::engine(&roster, &result_source.target.engine()),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let references = result_rows
        .iter()
        .enumerate()
        .map(|(ordinal, native)| {
            DiagnosticEvidenceRef::from_export(&result_source, &digest(b"gateway-manifest"), native, ordinal as u32)
                .unwrap()
        })
        .collect::<Vec<_>>();
    let report = DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::CompilationAdmission {
        report: Box::new(CompilationAdmissionReport {
            observation: references[0].clone(),
            gateways: vec![references[1].clone()],
        }),
    }));
    assert!(
        result_source.has_rows_of(
            &report,
            &references
                .iter()
                .zip(&result_rows)
                .map(|(reference, row)| DiagnosticOriginalRow { reference, record: &row.record })
                .collect::<Vec<_>>(),
            None
        )
    );
    episode.report = Some(report);
    let focus = SourceReadFocus {
        basis: Box::new(basis),
        target: source.target.clone(),
        question: SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
        prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::CompilationAdmission {
            observation: Box::new(references[0].clone()),
        }),
    };
    episode.analysis = DiagnosticAnalysisStatus::Partial;
    assert!(episode.is_valid());
    Original {
        source,
        row,
        focus,
        execution,
        episode,
        prerequisite_source: result_source,
        prerequisite_references: references,
        prerequisite_rows: result_rows,
    }
}

#[test]
fn original_native_owner_requires_real_database_incarnation_member_process_and_updateability() {
    let original = original();
    let context = original.source.activity_read_context().unwrap();
    assert!(original.execution.is_place_of(&context));
    for missing in ["database-incarnation", "member", "epoch", "updateability", "target"] {
        let mut changed = context.clone();
        match missing {
            "member" => {
                let SourcePartition::InstanceLocal { member, .. } = &mut changed.partition else { panic!() };
                *member = None;
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition else { panic!() };
                *epoch = None;
            }
            "updateability" => changed.database_writable = None,
            _ => changed.partition = SourcePartition::Target,
        }
        assert!(LocalResourceReadScope::from_context(&changed).is_err(), "{missing}");
    }
}

#[test]
fn scope_matches_native_database_aliases_without_borrowing_new_member_epoch_or_updateability() {
    let original = original();
    let mut context = original.source.activity_read_context().unwrap();
    let CollectionTarget::Database(database) = &mut context.target else { panic!() };
    let culprit_model::identity::DatabaseLocation::Server { host, .. } = &mut database.location else { panic!() };
    *host = "another-owned-route.invalid".into();
    assert!(original.execution.is_place_of(&context));
    context.database_writable = Some(false);
    assert!(!original.execution.is_place_of(&context));
    context.database_writable = Some(true);
    let SourcePartition::InstanceLocal { epoch, .. } = &mut context.partition else { panic!() };
    *epoch = Some("replacement-process".into());
    assert!(!original.execution.is_place_of(&context));
}

#[test]
fn source_question_has_no_synthetic_activity_and_always_requires_parent_authentication() {
    let original = original();
    let focus = DiagnosticFocus::SourceRead { focus: Box::new(original.focus.clone()) };
    assert!(focus.is_valid());
    assert!(focus.activity_participant().is_none());
    assert_eq!(focus.parent(), original.focus.basis.as_ref());
    assert_eq!(focus.references().count(), 2, "the request, and the row of it in the earlier answer");
    let selection = CollectionSelection::SourceRead {
        focus: Box::new(original.focus),
        execution: Box::new(original.execution.into()),
    };
    let request =
        CollectionRequest { subject: CollectionSubject::Database, selection, budget: CollectionBudget::default() };
    request.validate().unwrap();
    assert!(request.focus().is_none());
    assert!(request.selection.requires_authenticated_parent());
    assert_eq!(
        request.collection(),
        TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)))
    );
}

#[test]
fn first_canonical_receipt_is_required_not_same_actor_in_another_capture_or_a_repaired_body() {
    let original = original();
    assert!(original.focus.matches_basis(&original.source, &original.row, &original.execution.clone().into()));
    let mut another = original.row.clone();
    another.capture.observation_id = "later-same-actor".into();
    assert!(!original.focus.matches_basis(&original.source, &another, &original.execution.clone().into()));
    let mut changed = original.row.clone();
    let TelemetryRecord::Activity(actor) = &mut changed.record else { panic!() };
    actor.key.request.as_mut().unwrap().generation = "recycled-request".into();
    assert!(!original.focus.matches_basis(&original.source, &changed, &original.execution.clone().into()));
    assert!(original.episode.plan_source_read_focus(&original.focus, &original.source, &changed).is_err());
}

#[test]
fn a_canonical_original_wait_cannot_grant_source_read_authority_to_a_known_prelogin_request() {
    let roster = culprit_portable_roster::builtin_roster();
    for lifecycle in [SessionLifecycle::PoolResetPrelogin, SessionLifecycle::Connecting, SessionLifecycle::Unknown] {
        let mut original = original();
        let TelemetryRecord::Activity(actor) = &mut original.row.record else { panic!() };
        actor.session_context = Some(Box::new(ActivitySessionContext {
            lifecycle,
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: None,
        }));
        let row = ExportedRecord::new_in(
            &original.source,
            &original.row.capture,
            original.row.record.clone(),
            crate::test_support::engine(&roster, &original.source.target.engine()),
        )
        .unwrap();
        let basis =
            DiagnosticEvidenceRef::from_export(&original.source, &original.focus.basis.manifest_sha256, &row, 0)
                .unwrap();
        basis.validate_canonical_record(&original.source, &row.record).unwrap();
        *original.focus.basis = basis;
        assert!(original.focus.is_valid());
        assert_eq!(
            original.focus.matches_basis(&original.source, &row, &original.execution.clone().into()),
            lifecycle == SessionLifecycle::Unknown
        );
    }
}

#[test]
fn a_completed_gateway_answer_and_quiet_symptom_keep_separate_finite_source_debt() {
    let original = original();
    let enrolled = original.episode.enroll_source_read(original.focus.clone()).unwrap();
    assert_eq!(enrolled.report, original.episode.report);
    assert_eq!(enrolled.analysis, original.episode.analysis);
    let collecting = enrolled.transition_source_read(&original.focus, SourceReadStageState::Collecting).unwrap();
    let mut quiet = collecting.clone();
    quiet.lifecycle = DiagnosticLifecycle::Resolved;
    quiet.recovery = Some(DiagnosticRecoveryProof::CompleteScope {
        capture: crate::test_support::captures::empty_inventory_after(&original.focus.basis),
    });
    assert!(quiet.is_valid());
    assert!(quiet.retained_in_checkpoint());
    let result = result_capture(&original);
    let captured = quiet
        .transition_source_read(&original.focus, answer_without_rows(&original, &completed(&original), &result))
        .unwrap();
    assert!(!captured.retained_in_checkpoint());
    assert_eq!(captured.source_read_captures().collect::<Vec<_>>(), vec![&result]);
    assert_eq!(captured.source_read_capture(original.focus.question), Some(&result));
    assert!(captured.source_read_capture(SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents)).is_none());
    assert!(captured.transition_source_read(&original.focus, SourceReadStageState::Collecting).is_err());
    assert_eq!(captured.report, original.episode.report);
}

#[test]
fn revision_keeps_basis_after_latest_changes_and_refuses_erasing_stage_or_replacing_gateway_report() {
    let original = original();
    let enrolled = original.episode.enroll_source_read(original.focus.clone()).unwrap();
    let revision = DiagnosticRevision::between(Some(&original.episode), enrolled.clone(), "2020-01-01T12:00:02Z")
        .unwrap()
        .unwrap();
    assert!(revision.inputs.contains(&original.focus.basis));
    let mut removed = enrolled.clone();
    removed.source_reads = SourceReadStages::new();
    assert!(DiagnosticRevision::between(Some(&enrolled), removed, "2020-01-01T12:00:03Z").is_err());
    let mut replaced = enrolled.clone();
    let Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::CompilationAdmission { report }))) =
        &mut replaced.report
    else {
        panic!()
    };
    report.observation.payload_sha256 = digest(b"foreign-gateway-original").into();
    assert!(report.is_valid(), "a structurally valid foreign receipt still cannot replace the enrolled prerequisite");
    assert!(DiagnosticRevision::between(Some(&enrolled), replaced, "2020-01-01T12:00:03Z").is_err());
}

fn description(original: &Original, until: &str) -> CollectionDescription {
    let context = NativeReadContext {
        target: original.source.target.clone(),
        partition: original.execution.partition.clone(),
        database_writable: Some(true),
        observed_from: "2020-01-01T12:00:02Z".into(),
        observed_until: until.into(),
    };
    CollectionDescription {
        target: original.source.target.clone(),
        partition: SourcePartition::Target,
        source: "query-compilation".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: original.focus.question.dataset().unwrap(),
                records: 0,
                observed_from: "2020-01-01T12:00:02Z".into(),
                observed_until: until.into(),
                sources: vec![StateSourceCoverage::observed("query-compilation".into(), 0, false)],
            },
            original.focus.question,
            original.focus.key().unwrap(),
            Box::new(context),
        ),
    }
}

pub(in crate::telemetry) fn snapshot_request_fixture() -> (CollectionDescription, CollectionRequest) {
    let original = original();
    let source = description(&original, "2020-01-01T12:00:03Z");
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        budget: CollectionBudget::default(),
        selection: CollectionSelection::SourceRead {
            focus: Box::new(original.focus),
            execution: Box::new(original.execution.into()),
        },
    };
    (source, request)
}

#[test]
fn typed_result_keeps_logical_counter_scope_separate_from_qualified_execution_updateability() {
    let original = original();
    let source = description(&original, "2020-01-01T12:00:03Z");
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        budget: CollectionBudget::default(),
        selection: CollectionSelection::SourceRead {
            focus: Box::new(original.focus.clone()),
            execution: Box::new(original.execution.clone().into()),
        },
    };
    assert!(source.matches_request(&request).is_ok());
    assert!(source.observation.covers_request());
    let dataset_context = source.snapshot_read_context().unwrap();
    assert_eq!(dataset_context.partition, SourcePartition::Target);
    assert_eq!(dataset_context.database_writable, None);
    assert!(!dataset_context.has_qualified_local_owner());
    assert!(original.execution.is_place_of(source.observation.execution_context().unwrap()));
    let mut wrong_partition = source.clone();
    wrong_partition.partition = original.execution.partition.clone();
    let mut wrong_context = source.clone();
    let mut wrong_key = source.clone();
    let SourceObservation::Snapshot {
        header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { execution, .. })),
        ..
    } = &mut wrong_context.observation
    else {
        unreachable!()
    };
    execution.database_writable = Some(false);
    let SourceObservation::Snapshot {
        header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { focus_key, .. })),
        ..
    } = &mut wrong_key.observation
    else {
        unreachable!()
    };
    *focus_key = digest(b"another question's exact focus");
    let mut ordinary = source;
    ordinary.observation = SourceObservation::plain_snapshot(ordinary.observation.snapshot().unwrap().clone());

    let mut seen = std::collections::BTreeSet::new();
    for (description, rule) in [
        (wrong_partition, "telemetry.request.match_partition_consistent"),
        (wrong_context, "telemetry.request.snapshot_read_execution_context_matches"),
        (wrong_key, "telemetry.request.snapshot_read_focus_key_matches"),
        (ordinary, "telemetry.request.snapshot_read_shape"),
    ] {
        let error = description.matches_request(&request).unwrap_err();
        let actual = error.diagnostic().unwrap().locator_in_test().unwrap();
        assert_eq!(actual, rule);
        assert!(seen.insert(actual.to_owned()), "{actual}");
    }
}

#[test]
fn final_native_execution_must_match_the_provisional_owner_and_preserve_ordered_native_bounds() {
    let original = original();
    let completed = description(&original, "2020-01-01T12:00:03Z");
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { focus_key, execution })),
        ..
    } = &completed.observation
    else {
        panic!()
    };
    let mut provisional = completed.clone();
    provisional.observation = SourceObservation::paged_source_read(
        PagedSnapshotDescription {
            dataset: snapshot.dataset,
            observed_from: snapshot.observed_from.clone(),
            sources: vec!["query-compilation".into()],
        },
        completed.observation.source_read_question().unwrap(),
        focus_key.clone(),
        Box::new(NativeReadContext { observed_until: execution.observed_from.clone(), ..*execution.clone() }),
    );
    assert!(provisional.completed(SourceCompletion::Verified).is_err());
    assert_eq!(provisional.completed(SourceCompletion::Changed).unwrap(), None);
    assert_eq!(
        provisional.completed(SourceCompletion::source_read(snapshot.clone(), execution.clone())).unwrap(),
        Some(completed.clone())
    );
    for defect in ["epoch", "updateability", "clock"] {
        let mut current = execution.clone();
        match defect {
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut current.partition else { panic!() };
                *epoch = Some("new-process".into());
            }
            "updateability" => current.database_writable = None,
            _ => current.observed_until = "2020-01-01T12:00:01Z".into(),
        }
        assert!(provisional.completed(SourceCompletion::source_read(snapshot.clone(), current)).is_err(), "{defect}");
    }
}

fn completed(original: &Original) -> CollectionDescription {
    description(original, "2020-01-01T12:00:03Z")
}

/// What a read that returned no rows says about its question.
fn answer_without_rows(
    original: &Original,
    source: &CollectionDescription,
    capture: &DiagnosticCaptureRef,
) -> SourceReadStageState {
    let answer = original.focus.answer_from_originals(&original.source, &original.row, source, capture, &[]).unwrap();
    SourceReadStageState::Answered { answer: Box::new(answer) }
}

fn result_capture(original: &Original) -> DiagnosticCaptureRef {
    DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: "completed-compilation-history".into(),
            revision: Some(CaptureRevision {
                outbox_id: "owned-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "3".into(),
            }),
        },
        manifest_sha256: digest(b"actual-completed-source-read-manifest").into(),
        source_scope_id: description(original, "2020-01-01T12:00:03Z").captured_range().unwrap().scope_id,
    }
}

#[test]
fn measured_read_requires_the_exact_execution_scope_before_admission() {
    use crate::telemetry::RecipeExecutionAdmission;
    let first = original_in_epoch(Some("first-process"));
    let later = original_in_epoch(Some("next-process"));
    let (recipe, _) = recipe(&first);
    let select = |input: Original| {
        RecipeExecutionAdmission::for_scope(
            &recipe,
            RecipeCostScope::NativeRead(input.execution.into()),
            &recipe.budget,
        )
    };
    assert!(recipe.is_valid());
    assert_ne!(first.execution, later.execution);
    assert!(select(first).is_ok());
    assert!(select(later).is_err());
}

fn recipe(original: &Original) -> (RecipeDescriptor, culprit_model::ComponentVersion) {
    let component = culprit_model::ComponentVersion::package("fixture-source-read", "1", Some("fixture-revision"));
    let receipt = RecipeCostReceipt {
        recipe_id: "fixture.compilation-history".into(),
        recipe_version: 1,
        purpose: RecipePurpose::Investigation,
        selector: SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory).selector(),
        scope: RecipeCostScope::NativeRead(original.execution.clone().into()),
        component: component.clone(),
        tested_budget: CollectionBudget::default(),
        // This is structurally separate retained evidence. A selected provider's authenticated native-cost
        // verifier is still mandatory; these pure fixture relations never qualify a production source.
        evidence: original.episode.report.as_ref().unwrap().evidence().clone(),
        read_metrics: ReadWorkMetrics {
            connection_work: None,
            native_session_work: None,
            active_tasks: 0,
            untracked_tasks: 0,
            measured_loads: Default::default(),
            templates: vec![ReadQueryMetrics {
                template_id: digest(b"owned-fixture-template"),
                statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                completed_tasks: 1,
                failures: 0,
                timeouts: 0,
                cancellations: 0,
                unconfirmed_cancellations: 0,
                stop_causes: vec![],
                rows_decoded: culprit_model::Counter::new(1),
                charged_value_bytes: culprit_model::Counter::new(100),
                client_elapsed_ms: 1.0,
                slowest: None,
            }],
        },
    };
    (
        RecipeDescriptor {
            id: receipt.recipe_id.clone(),
            version: receipt.recipe_version,
            late_by_seconds: 0,
            purpose: RecipePurpose::Investigation,
            selector: receipt.selector.clone(),
            subjects: vec![RecipeSubject::Database],
            budget: CollectionBudget::default(),
            admission: RecipeAdmission::Measured(Box::new(receipt)),
            keeps_seconds: None,
            uses: None,
        },
        component,
    )
}

#[test]
fn finite_source_admission_is_question_specific_and_requires_exact_native_cost_scope() {
    let original = original();
    let enrolled = original.episode.enroll_source_read(original.focus.clone()).unwrap();
    let (recipe, component) = recipe(&original);
    let intent = DiagnosticInvestigationIntent::new_source_read(
        &enrolled,
        &recipe,
        original.focus.clone(),
        original.execution.clone(),
        &component,
        &CollectionBudget::default(),
    )
    .unwrap();
    assert!(intent.is_valid());
    assert!(intent.matches_parent_record(&original.source, &original.row));
    assert!(intent.matches_admission(&enrolled, &recipe, &component, &CollectionBudget::default()));
    assert!(intent.matches_result_source(&description(&original, "2020-01-01T12:00:03Z")));
    let terminal = enrolled
        .transition_source_read(
            &original.focus,
            SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::SourceChanged },
        )
        .unwrap();
    assert!(!intent.matches_admission(&terminal, &recipe, &component, &CollectionBudget::default()));
    for selector in [
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::CompilationAdmission,
        )),
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::CachedRuntime,
        )))),
    ] {
        let mut other = recipe.clone();
        other.selector = selector.clone();
        let RecipeAdmission::Measured(receipt) = &mut other.admission else { panic!() };
        receipt.selector = selector;
        assert!(!receipt.is_valid(), "no generic snapshot or Activity approval follows from this NativeRead scope");
    }
    let mut owner = crate::telemetry::DiagnosticInvestigationLineage::from_intent(&intent).unwrap();
    let mssql_roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let postgres_roster =
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    assert!(mssql_roster.admit_value(&owner).is_ok());
    assert!(postgres_roster.admit_value(&owner).is_err());
    let changed = &mut owner.intent;
    let receipt = changed.qualification.measured_mut().unwrap();
    let RecipeCostScope::NativeRead(SourceReadExecutionScope::Local(execution)) = &mut receipt.scope else { panic!() };
    execution.database_writable = Some(false);
    assert!(!changed.matches_admission(&enrolled, &recipe, &component, &CollectionBudget::default()));
    assert!(!changed.matches_parent_record(&original.source, &original.row));
    assert!(!changed.matches_result_source(&description(&original, "2020-01-01T12:00:03Z")));
    assert!(owner.checked_intent().is_err());
}

fn enrolled_collection() -> (Original, DiagnosticEpisode, DiagnosticInvestigationIntent) {
    let original = original();
    let enrolled = original.episode.enroll_source_read(original.focus.clone()).unwrap();
    let (recipe, component) = recipe(&original);
    let intent = DiagnosticInvestigationIntent::new_source_read(
        &enrolled,
        &recipe,
        original.focus.clone(),
        original.execution.clone(),
        &component,
        &CollectionBudget::default(),
    )
    .unwrap();
    let collecting = enrolled.transition_source_read(&original.focus, SourceReadStageState::Collecting).unwrap();
    (original, collecting, intent)
}

#[test]
fn the_settled_source_attempt_and_episode_must_name_the_same_result_capture() {
    use crate::telemetry::{DiagnosticInvestigationEvent, DiagnosticInvestigationOutcome, DiagnosticRevision};
    use culprit_protocol::{SourceWorkState, collector_fleet::DiagnosticAttemptReceipt};
    let (original, collecting, intent) = enrolled_collection();
    let result = result_capture(&original);
    let complete = |source: &CollectionDescription, capture: &DiagnosticCaptureRef| {
        collecting.complete_source_read_from_originals(&intent, &original.source, &original.row, source, capture, &[])
    };
    let completed = complete(&completed(&original), &result).unwrap();
    let seal = |capture: DiagnosticCaptureRef| {
        let event = DiagnosticInvestigationEvent {
            intent: Box::new(intent.clone()),
            attempt: Some(DiagnosticAttemptReceipt {
                capture: capture.capture.clone(),
                manifest_sha256: Some(capture.manifest_sha256.clone()),
            }),
            source_work: SourceWorkState::Quiescent,
            outcome: DiagnosticInvestigationOutcome::Captured { capture, found: None },
        };
        assert!(event.is_valid());
        DiagnosticRevision::with_investigation(&collecting, completed.clone(), event, "2020-01-01T12:00:04Z")
    };
    let revision = seal(result.clone()).unwrap().unwrap();
    assert!(revision.is_valid());
    // The incident of a statement takes such a step without its hour, which is gone by then.
    assert!(revision.episode.only_changed_questions(&collecting));
    assert!(!revision.episode.only_took_over_answers(&collecting), "it has asked itself");
    let mut seen_later = revision.episode.clone();
    seen_later.last_seen_at = culprit_model::UtcInstant::parse("2020-01-01T13:00:00Z").unwrap();
    assert!(!seen_later.only_changed_questions(&collecting));
    let mut other = result;
    other.capture.observation_id = "different-completed-compilation-history".into();
    other.manifest_sha256 = digest(b"another actual result").into();
    assert!(seal(other).is_err());
}

#[test]
fn source_completion_retains_one_actual_result_capture_and_never_completes_the_waiter_question() {
    let (original, collecting, intent) = enrolled_collection();
    let result = result_capture(&original);
    let complete = |source: &CollectionDescription, capture: &DiagnosticCaptureRef| {
        collecting.complete_source_read_from_originals(&intent, &original.source, &original.row, source, capture, &[])
    };
    let completed = complete(&completed(&original), &result).unwrap();
    assert_eq!(completed.source_read_captures().collect::<Vec<_>>(), vec![&result]);
    assert_eq!(completed.analysis, original.episode.analysis);
    assert_eq!(completed.report, original.episode.report);
    let SourceReadStageState::Answered { answer } = &completed.source_reads.get(original.focus.question).unwrap().state
    else {
        panic!("a compile history without rows is still an answer")
    };
    let history = answer.history();
    assert!(history[0].render().starts_with("Nothing was compiled in the hour before the read"), "{history:?}");
    assert!(complete(&original.source, &original.focus.basis.capture_ref()).is_err());
    let mut wrong = result.clone();
    wrong.source_scope_id = digest(b"foreign-result-scope");
    assert!(complete(&self::completed(&original), &wrong).is_err());
}

#[test]
fn a_fresh_activity_route_can_prove_the_same_execution_owner_but_not_a_logical_snapshot_or_changed_updateability() {
    let original = original();
    let expected = RecipeCostScope::NativeRead(original.execution.clone().into());
    assert!(original.source.matches_recipe_scope(&expected));
    for defect in ["updateability", "unknown-updateability", "unknown-owner", "process", "database"] {
        let mut current = original.source.clone();
        let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut current.observation
        else {
            panic!()
        };
        match defect {
            "updateability" => frame.database_writable = Some(false),
            "unknown-updateability" => frame.database_writable = None,
            "unknown-owner" => current.partition = SourcePartition::Target,
            "process" => {
                frame.epoch = Some("new-native-process".into());
                let SourcePartition::InstanceLocal { epoch, .. } = &mut current.partition else { panic!() };
                *epoch = frame.epoch.clone();
            }
            _ => {
                let CollectionTarget::Database(target) = &mut current.target else { panic!() };
                target.incarnation = Some("another-native-database".into());
            }
        }
        assert!(!current.matches_recipe_scope(&expected), "{defect}");
    }
    let mut logical = description(&original, "2020-01-01T12:00:03Z");
    logical.observation = SourceObservation::plain_snapshot(logical.observation.snapshot().unwrap().clone());
    assert!(!logical.matches_recipe_scope(&expected));
}

/// The answer has to come from the database, the run of the server and the role that the question was admitted for.
#[test]
fn a_source_question_takes_no_answer_from_another_owner() {
    let (original, _, intent) = enrolled_collection();
    let answer = completed(&original);
    assert!(intent.matches_result_source(&answer));
    for changed in ["database", "partition", "run", "role"] {
        let mut other = answer.clone();
        let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } =
            &mut other.observation
        else {
            panic!("a completed read")
        };
        match changed {
            "database" => {
                let CollectionTarget::Database(database) = &mut other.target else { panic!("a database") };
                database.incarnation = Some("another".into());
            }
            "partition" => other.partition = original.execution.partition.clone(),
            "run" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut header.execution.partition else { panic!() };
                *epoch = Some("another".into());
            }
            _ => header.execution.database_writable = Some(false),
        }
        assert!(!intent.matches_result_source(&other), "{changed}");
    }
}

/// Whoever reads the published copy learns that there is a reason, and that it was left out. A question that is asked again
/// still has the reason of its last try.
#[test]
fn a_published_question_says_that_its_reason_was_left_out_only_if_it_has_one() {
    let original = original();
    let next = |episode: &DiagnosticEpisode, state| episode.transition_source_read(&original.focus, state).unwrap();
    let new = original.episode.enroll_source_read(original.focus.clone()).unwrap();
    let put_off = next(&new, SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::BudgetExhausted });
    let asked_again = next(&put_off, SourceReadStageState::Collecting);
    let inputs: Vec<_> = original.focus.references().cloned().collect();
    let says = |episode: &DiagnosticEpisode| {
        let stage = episode.source_reads.get(original.focus.question).unwrap();
        let copy = crate::telemetry::publication::question(episode, stage, &inputs).unwrap();
        let left_out = copy.withheld.contains(&culprit_protocol::diagnostic_revision::WithheldPart::Reason);
        (stage.state.issue().is_some(), stage.last_try.is_some(), left_out)
    };
    let said = [&new, &put_off, &asked_again].map(says);
    assert_eq!(said, [(false, false, false), (true, false, true), (false, true, true)]);
}

#[test]
fn enrolling_separate_source_debt_cannot_reopen_an_analyzed_gateway_question() {
    let mut original = original();
    original.episode.analysis = DiagnosticAnalysisStatus::Analyzed;
    let enrolled = original.episode.enroll_source_read(original.focus.clone()).unwrap();
    let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &original.source.observation
    else {
        panic!()
    };
    let TelemetryRecord::Activity(actor) = &original.row.record else { panic!() };
    let gateway = DiagnosticFocus::own(crate::telemetry::MssqlDiagnosticFocus::CompilationAdmission {
        focus: Box::new(ActivityRequestFocus {
            parent: original.focus.basis.as_ref().clone(),
            target: original.source.target.clone(),
            partition: original.source.partition.clone(),
            database_writable: frame.database_writable,
            source: original.source.source.clone(),
            epoch: frame.epoch.clone(),
            original_observed_at: frame.at.clone(),
            original: actor.as_ref().clone(),
            statement_identity: actor.statement_identity.clone(),
        }),
        waiters: None,
    });
    assert!(enrolled.matches_focus(&gateway));
    assert_eq!(enrolled.analysis, DiagnosticAnalysisStatus::Analyzed);
    assert!(!enrolled.needs_question(&gateway));
    assert_eq!(
        enrolled.plan_focus(&original.source, actor, &original.focus.basis).unwrap(),
        DiagnosticFocusPlan::NotRequired
    );
}

/// Everything that the earlier answer read, as the collector hands it over. The question names only the row of its request.
fn prerequisite_rows(original: &Original) -> Vec<DiagnosticOriginalRow<'_>> {
    original
        .prerequisite_references
        .iter()
        .zip(&original.prerequisite_rows)
        .map(|(reference, row)| DiagnosticOriginalRow { reference, record: &row.record })
        .collect()
}

#[test]
fn compiler_followup_keeps_the_native_request_database_role_and_statement_across_observations() {
    let original = original();
    let result = original.prerequisite_source.focused_compilation_admission().unwrap();
    let TelemetryRecord::Activity(actor) = &original.row.record else { panic!() };
    let mut context = original.source.activity_read_context().unwrap();
    let source = &original.source.source;
    assert!(result.matches_original_request(source, &context, actor));
    assert!(!result.matches_original_request("foreign-activity", &context, actor));
    let mut reused = actor.clone();
    reused.statement_identity = Some(NativeIdentity::new("other-native-statement"));
    assert!(!result.matches_original_request(source, &context, &reused));
    context.database_writable = Some(!context.database_writable.unwrap());
    assert!(context.has_qualified_local_owner());
    assert!(!result.matches_original_request(source, &context, actor));
    context.database_writable = None;
    assert!(!result.matches_original_request(source, &context, actor));
}

#[test]
fn exact_closed_gateway_prerequisite_cannot_be_missing_foreign_or_rebound_to_a_same_id_request() {
    let original = original();
    assert!(original.focus.matches_prerequisite_input(
        &original.source,
        &original.row,
        &original.prerequisite_source,
        &prerequisite_rows(&original)
    ));
    for missing in [&prerequisite_rows(&original)[..1], &[]] {
        assert!(!original.focus.matches_prerequisite_input(
            &original.source,
            &original.row,
            &original.prerequisite_source,
            missing
        ));
    }
    let foreign = original_in_epoch(Some("another-native-process"));
    let mut rebound = original.focus.clone();
    rebound.prerequisite = foreign.focus.prerequisite.clone();
    assert!(rebound.is_valid());
    let waiting = rebound.prerequisite.observation().unwrap();
    assert!(foreign.prerequisite_source.own_answer_about(waiting, &prerequisite_rows(&foreign)).is_some());
    assert!(!rebound.matches_prerequisite_input(
        &original.source,
        &original.row,
        &foreign.prerequisite_source,
        &prerequisite_rows(&foreign)
    ));
    let mut changed = original.focus.clone();
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::CompilationAdmission { observation }) =
        &mut changed.prerequisite
    else {
        panic!()
    };
    observation.payload_sha256 = digest(b"different-valid-digest").into();
    assert!(changed.is_valid());
    assert!(!changed.matches_prerequisite_input(
        &original.source,
        &original.row,
        &original.prerequisite_source,
        &prerequisite_rows(&original)
    ));
    let enrolled = original.episode.enroll_source_read(original.focus.clone()).unwrap();
    let mut replaced = enrolled.clone();
    replaced.source_reads =
        SourceReadStages::from_stages(vec![SourceReadStage::new(changed, SourceReadStageState::Pending)]).unwrap();
    assert!(!replaced.is_valid(), "the flat prerequisite is byte-bound to the original gateway report");
}

#[test]
fn restored_admitted_debt_does_not_grant_a_replacement_source_read() {
    let original = original();
    let collecting = original
        .episode
        .enroll_source_read(original.focus.clone())
        .unwrap()
        .transition_source_read(&original.focus, SourceReadStageState::Collecting)
        .unwrap();
    assert!(collecting.has_owed_question());
    assert!(!collecting.source_reads.get(original.focus.question).unwrap().needs_admission());
    assert!(matches!(
        collecting.plan_source_read_focus(&original.focus, &original.source, &original.row).unwrap(),
        DiagnosticFocusPlan::NotRequired
    ));
}

#[test]
fn baseline_source_cost_is_independent_of_an_episode_but_cannot_authorize_an_investigation() {
    use culprit_protocol::ProfileSelection;
    let original = original();
    let (mut recipe, component) = recipe(&original);
    recipe.purpose = RecipePurpose::Baseline;
    let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { panic!() };
    receipt.purpose = RecipePurpose::Baseline;
    assert!(recipe.is_valid());
    let RecipeAdmission::Measured(receipt) = &recipe.admission else { panic!() };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::QueryCompilation,
        ))),
        budget: receipt.tested_budget.clone(),
    };
    assert!(RecipeSelector::accepts_native_selection(&request, RecipePurpose::Baseline, Some(&receipt.scope)));
    let selected = CollectionRequest {
        subject: request.subject.clone(),
        selection: CollectionSelection::SourceRead {
            focus: Box::new(original.focus.clone()),
            execution: Box::new(original.execution.clone().into()),
        },
        budget: request.budget.clone(),
    };
    selected.validate().unwrap();
    assert!(
        !RecipeSelector::accepts_native_selection(&selected, RecipePurpose::Baseline, Some(&receipt.scope)),
        "a baseline receipt cannot admit a focused investigation even on its exact native owner"
    );
    assert!(
        DiagnosticInvestigationIntent::new_source_read(
            &original.episode,
            &recipe,
            original.focus.clone(),
            original.execution.clone(),
            &component,
            &recipe.budget
        )
        .is_err()
    );
    let mut changed_purpose = recipe.clone();
    changed_purpose.purpose = RecipePurpose::Investigation;
    assert!(!changed_purpose.is_valid());
    let mut value = serde_json::to_value(receipt).unwrap();
    value.as_object_mut().unwrap().remove("purpose");
    assert!(serde_json::from_value::<RecipeCostReceipt>(value).is_err());
}

mod stages;

#[test]
fn no_question_is_answered_by_a_database_that_has_changed_its_role() {
    for question in SourceReadQuestion::all() {
        let mut original = super::super::native_read_context::tests::read_context();
        let CollectionTarget::Database(database) = &mut original.target else { panic!() };
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut original.partition else { panic!() };
        database.engine = question.admission_owner().unwrap_or(culprit_portable_roster::engine_ids::MSSQL);
        member.engine = database.engine.clone();
        let authority = question.policy().authority;
        let writable = authority != ReadAuthority::ReadableSecondary;
        original.database_writable = Some(writable);
        if authority == ReadAuthority::Node {
            member.kind = SharedResourceKind::Node;
            original.database_writable = None;
        }
        let execution = SourceReadExecutionScope::from_context(question, &original).unwrap();
        assert!(execution.matches_original_context(&original), "{question:?}");
        original.database_writable = Some(!writable);
        assert!(!execution.matches_original_context(&original), "{question:?}");
        assert!(!execution.is_place_of(&original), "{question:?}");
    }
}

#[test]
fn a_source_read_cannot_borrow_a_missing_unrelated_or_foreign_question_scope() {
    let source = description(&original(), "2020-01-01T12:00:03Z");
    assert!(source.partition_is_consistent());
    for scope in [
        None,
        SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata)
            .snapshot_scope(culprit_portable_roster::engine_ids::POSTGRES),
        SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)
            .snapshot_scope(culprit_portable_roster::engine_ids::MSSQL),
    ] {
        let mut changed = source.clone();
        let SourceObservation::Snapshot { scope: captured, .. } = &mut changed.observation else { panic!() };
        *captured = scope;
        assert!(!changed.partition_is_consistent());
        assert!(!changed.observation.covers_request());
    }
}

#[test]
fn native_question_scope_decodes_only_for_the_original_question_owner() {
    let mssql = SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation);
    let postgres = SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata);
    for (question, owner, other) in [
        (mssql, culprit_portable_roster::engine_ids::MSSQL, culprit_portable_roster::engine_ids::POSTGRES),
        (postgres, culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::MSSQL),
    ] {
        let scope = question.snapshot_scope(owner.clone()).unwrap();
        let replay: crate::facts::EngineFact = serde_json::from_slice(&serde_json::to_vec(&scope).unwrap()).unwrap();
        assert_eq!(scope, replay);
        assert_eq!(replay.engine(), owner);
        assert!(question.snapshot_scope(other).is_none());
    }
    let recovery = SourceReadQuestion::ReadableSecondaryRecovery;
    for owner in [culprit_portable_roster::engine_ids::MSSQL, culprit_portable_roster::engine_ids::POSTGRES] {
        assert_eq!(recovery.snapshot_scope(owner.clone()).unwrap().engine(), owner);
    }
    assert!(recovery.snapshot_scope(culprit_portable_roster::engine_ids::YUGABYTE).is_none());
}

/// An engine that has no question about a trouble says so, and nobody asks it then.
#[test]
fn every_engine_decides_what_it_asks_about_a_trouble_that_all_of_them_can_have() {
    use SourceReadQuestion::{Mssql, Mysql, ReadableSecondaryRecovery};
    use culprit_mysql_knowledge::source_question::MysqlQuestion::MetadataLockContext;
    let waiting = original();
    let TelemetryRecord::Activity(request) = &waiting.row.record else { panic!("a poll saw the request") };
    let (key, query) =
        (&request.key, culprit_model::NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() });
    let query_ids = culprit_protocol::QueryIdGeneration::InTarget;
    let client = FollowupCause::ClientOutput { key, statement: None };
    for (cause, asked) in [
        (FollowupCause::LockWait(key), vec![Mysql(MetadataLockContext)]),
        (client, vec![Mssql(MssqlQuestion::OutputGrantRetention)]),
        (
            FollowupCause::CurrentWork(&waiting.focus.basis),
            vec![
                ReadableSecondaryRecovery,
                Mssql(MssqlQuestion::CurrentExecutionProfile),
                Mssql(MssqlQuestion::RelationalInputContext),
            ],
        ),
        (FollowupCause::UnseenWork(key), vec![ReadableSecondaryRecovery, Mssql(MssqlQuestion::StatementDefinitions)]),
        (
            FollowupCause::StatementHour {
                trigger: SharedTrigger::FailingStatement,
                query: &query,
                query_ids: query_ids.clone(),
            },
            vec![Mssql(MssqlQuestion::CompilationHistory)],
        ),
        (FollowupCause::StatementHour { trigger: SharedTrigger::HeavyStatement, query: &query, query_ids }, vec![]),
    ] {
        for question in SourceReadQuestion::all() {
            assert_eq!(question.is_asked_about(&cause), asked.contains(&question), "{question:?} about {cause:?}");
        }
    }
}
