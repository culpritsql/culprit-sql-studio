//! Real sealed-outbox/runtime ownership with synthetic native facts; these receipts do not qualify production cost.

use crate::capture_fixtures::mssql_test_ext::{ActivityRequestMemoryFocusResult, CollectionDescriptionMssqlTestExt};
use culprit_core::telemetry::EngineDiagnosis;
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_mssql::request_work::memory::ExecutionGrantState;
use culprit_mssql::test_support::statement;
use culprit_mssql_portable::reports::focus::{FocusSourceState, RequestMemoryMembership};

use culprit_mssql_portable::capture::MssqlDataset;

use culprit_mssql_portable::reports::admission::GrantStatementRelationship;

use super::{
    runtime::Runtime,
    support::{Frame, Harness},
};
use crate::capture_fixtures::observations::request_memory_evidence;
use crate::collector::diagnostics::analyze_pending;
use crate::collector::fleet::journal::FocusedStage;
use crate::collector::fleet::scheduler::Outcome;
use crate::collector::outbox::DiagnosticInputState;
use crate::collector::outbox::Outbox;
use culprit_core::telemetry::*;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable},
    time::SourceContinuity,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityWaitClass, CollectionStatus, DiagnosticAnalysisStatus, DiagnosticLifecycle,
};
use std::sync::atomic::Ordering;
use tokio_util::sync::CancellationToken;

pub(super) fn focused_frame(selected: &SnapshotSelectionFocus) -> Frame {
    let focus = selected.participant();
    let (_, mut records) =
        request_memory_evidence(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }, true);
    let TelemetryRecord::Operational(row) = &mut records[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::mssql_test_ext::MssqlFact::ExecutionGrant(grant),
    )) = &mut row.body
    else {
        panic!()
    };
    let at = (chrono::DateTime::parse_from_rfc3339(&focus.original_observed_at).unwrap()
        + chrono::Duration::seconds(1))
    .to_rfc3339();
    grant.identity = NativeIdentity::new("synthetic-native-grant")
        .qualified("session-generation", &focus.original.key.session.generation);
    grant.observed_at = at.clone();
    grant.state = ExecutionGrantState::Waiting;
    grant.granted_without_offset = None;
    grant.granted_kibibytes = None;
    grant.wait_ms = Some(Counter::new(40_000));
    grant.native_null_columns.retain(|name| name != "wait_time_ms");
    grant.native_null_columns.extend(["grant_time".into(), "granted_memory_kb".into()]);
    grant.request = Some(focus.original.clone());
    grant.native_properties.insert("plan_handle".into(), statement::plan("01").into());
    grant.statement_relationship = if focus.original.statement.is_available() {
        GrantStatementRelationship::ObservedCurrentStatement
    } else {
        GrantStatementRelationship::Unresolved
    };
    row.key = grant.key().unwrap();
    Frame {
        source: CollectionDescription {
            target: focus.target.clone(),
            partition: focus.partition.clone(),
            source: row.source.to_string(),
            continuity: SourceContinuity::Unverified,
            observation: crate::capture_fixtures::mssql_test_ext::focused_request_memory(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
                    observed_from: at.clone(),
                    observed_until: at.clone(),
                    records: 1,
                    sources: vec![StateSourceCoverage::observed(row.source.to_string(), 1, true)],
                },
                ActivityRequestMemoryFocusResult {
                    focus: focus.clone(),
                    observed_from: at.clone(),
                    observed_until: at,
                    source: FocusSourceState::Matched,
                    membership: RequestMemoryMembership::Observed,
                    subject: Some(grant.identity.clone()),
                    resource: grant.resource.clone(),
                    peers: 0,
                    // The server has forgotten what they ran.
                    others: selected.others().map(|asked| focus.take_answers(asked, vec![], vec![])),
                },
            ),
        },
        records,
    }
}

pub(super) async fn fixture() -> Harness {
    let mut fixture = Harness::new(1).await;
    let (memory_source, _) =
        request_memory_evidence(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }, true);
    let activity = &mut fixture.backend.activity;
    activity.source.partition = memory_source.partition;
    let SourceObservation::Activity { snapshot: frame, .. } = &mut activity.source.observation else { panic!() };
    frame.epoch = activity.source.partition.native_epoch().map(str::to_owned);
    frame.database_writable = Some(true);
    let TelemetryRecord::Activity(row) = &mut activity.records[0] else { panic!() };
    row.elapsed_ms = Some(Counter::new(1));
    row.waiting_on_lock = None;
    row.blocking_status = ActivityBlockingStatus::Unknown;
    let wait = row.wait.as_mut().unwrap();
    wait.class = Some(ActivityWaitClass::ExecutionGrant);
    wait.native_type = Some("synthetic-native-grant-wait".into());
    wait.identified_resources.clear();
    wait.owners.clear();
    fixture.backend.recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::RequestMemory,
    ));
    fixture.backend.recipe.id = "synthetic.focused-request-memory".into();
    let RecipeAdmission::Measured(receipt) = &mut fixture.backend.recipe.admission else { panic!() };
    receipt.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::RequestMemory,
    ));
    receipt.recipe_id = fixture.backend.recipe.id.clone();
    receipt.scope = activity.source.diagnostic_scope().unwrap().into();
    fixture
}

#[tokio::test]
async fn an_admitted_memory_question_is_captured_consumed_and_replayed_without_replacing_its_original_episode() {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    assert!(runtime.enroll().await);
    let intents = runtime.fixture.journal.focused_intents().await.unwrap();
    let [intent] = intents.as_slice() else { panic!() };
    let intent = intent.clone();
    assert_eq!(
        intent.focus.selector(),
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::RequestMemory
        ))
    );
    let key = intent.key().unwrap();
    let parent = intent.focus.parent().clone();
    let original = runtime.fixture.outbox.diagnostic_evidence(&parent).await.unwrap();
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    assert_eq!(runtime.native_calls(), [2; 5]);
    let Outcome::FocusedComplete { result: capture } = &result.outcome else { panic!() };
    let capture = capture.clone();
    let manifest = runtime.fixture.outbox.verify(&capture.capture.observation_id).await.unwrap();
    assert_eq!(manifest.investigation_intent().unwrap().unwrap().key().unwrap(), key);
    let input = runtime
        .fixture
        .outbox
        .diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    assert_eq!(input.rows.len(), 1);
    let (_, result) = input.source.focused_request_memory_result().unwrap();
    assert_eq!(result.focus, *intent.focus.activity_participant().unwrap());
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::mssql_test_ext::MssqlFact::ExecutionGrant(grant),
            )),
        ..
    }) = &input.rows[0].row.record
    else {
        panic!()
    };
    assert!(result.accepts_observation(grant));
    assert_eq!(grant.requested_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
    runtime.finish(Outcome::FocusedComplete { result: capture.clone() }).await;
    runtime.reconcile().await;
    assert!(
        runtime.fixture.journal.focused_intent(&key).await.unwrap().is_some(),
        "unconsumed evidence retains its canonical intent and pin"
    );
    let policies = runtime.policies();
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        1
    );
    let revisions = runtime.revisions(&capture.capture).await;
    let [revision] = revisions.as_slice() else { panic!() };
    assert_eq!(revision.episode.id, intent.episode_id);
    assert_eq!(revision.episode.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(revision.episode.analysis, DiagnosticAnalysisStatus::Analyzed);
    assert!(revision.episode.recovery.is_none());
    assert_eq!(revision.episode.latest, parent);
    assert!(matches!(
        revision.episode.report,
        Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::RequestMemory { .. })))
    ));
    assert_eq!(
        runtime.fixture.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::Consumed
    );
    runtime.reconcile().await;
    assert!(runtime.fixture.journal.focused_intent(&key).await.unwrap().is_none());
    assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().is_empty());
    assert!(matches!(
        runtime.fixture.journal.focused_stage(&intent.episode_stage_key().unwrap()).await.unwrap(),
        Some(FocusedStage::Completed)
    ));
    assert!(!runtime.enroll().await, "the same active original symptom cannot spin another completed memory question");
    assert_eq!(runtime.native_calls(), [2; 5]);
    assert_eq!(runtime.fixture.outbox.diagnostic_evidence(&parent).await.unwrap(), original);
    let Harness { _directory: directory, outbox, journal, .. } = runtime.fixture;
    drop(outbox);
    drop(journal);
    let mut reopened =
        Outbox::open(crate::collector::capture::test_capture_admission(), &directory.path().join("outbox")).unwrap();
    let recovered = reopened.recover().await.unwrap();
    assert_eq!(recovered.source_debts, 0);
    let restored =
        reopened.diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
    assert_eq!(restored.investigation_intent().unwrap().unwrap().key().unwrap(), key);
    assert_eq!(reopened.diagnostic_evidence(&parent).await.unwrap(), original);
}

#[tokio::test]
async fn unqualified_or_rejected_memory_recipes_never_open_a_focused_source() {
    for unqualified in [true, false] {
        let mut fixture = fixture().await;
        if unqualified {
            fixture.backend.recipe.admission = RecipeAdmission::Unqualified;
        } else {
            fixture.backend.accept = false;
        }
        let mut runtime = Runtime::from_fixture(fixture).await;
        let calls = runtime.native_calls();
        assert!(!runtime.enroll().await);
        assert_eq!(runtime.native_calls(), calls);
        assert_eq!(runtime.fixture.backend.verified.load(Ordering::SeqCst), usize::from(!unqualified));
        assert!(runtime.fixture.journal.focused_intents().await.unwrap().is_empty());
        assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().is_empty());
    }
}
