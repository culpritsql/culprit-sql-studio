//! Real Outbox/Fleet/CAS ownership over controlled native facts; no fixture qualifies production cost.

use crate::capture_fixtures::mssql_test_ext::{MssqlAnswer, MssqlDiagnosticSignal};
use culprit_core::telemetry::EngineSignal;
use culprit_core::telemetry::NativeDataset;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;

use super::{
    runtime::Runtime,
    support::{Frame, Harness, unapproved_release},
};
use crate::capture_fixtures::investigations::compiler_admission::compiler_admission_investigation_fixture;
use crate::capture_fixtures::query_compilation_evidence;
use crate::collector::diagnostics::analyze_pending;
use crate::collector::fleet::journal::FocusedStage;
use crate::collector::fleet::scheduler::Outcome;
use crate::collector::outbox::DiagnosticInputState;
use culprit_core::telemetry::*;
use culprit_model::{MeasurementScope, coverage::StateSourceCoverage, time::SourceContinuity};
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, CollectionStatus, CollectionTarget, DiagnosticAnalysisStatus,
    LocalResourceReadScope, NativeReadContext, SourcePartition,
};
use tokio_util::sync::CancellationToken;

pub(super) mod archive;
mod failures;
pub(super) mod group_conflicts;
pub(super) mod group_members;
pub(super) mod log_rates;
pub(super) mod node_work;
pub(super) mod output_grants;
mod oversized;
pub(super) mod query_history;
pub(super) mod recovery;
mod retired;
pub(super) mod statement_plans;
pub(super) mod stopped_replicas;
pub(super) mod subscription_writers;
pub(super) mod temporary;
pub(super) mod transaction_metadata;
pub(super) mod workers;

/// The only read of this server is the one for the question, and somebody has measured its cost there.
pub(super) fn that_answers(mut fixture: Harness, question: SourceReadQuestion, id: &str) -> Harness {
    let recipe = &mut fixture.backend.recipe;
    recipe.id = id.into();
    recipe.selector = question.selector();
    let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { panic!("a measured recipe") };
    receipt.recipe_id = recipe.id.clone();
    receipt.selector = recipe.selector.clone();
    let context = fixture.backend.activity.source.source_read_context().unwrap();
    receipt.scope = RecipeCostScope::NativeRead(SourceReadExecutionScope::from_context(question, &context).unwrap());
    fixture
}

/// A poll of the server that answered this read, right after it. Nobody works there. Only a poll finds the way for the
/// questions about what the other reads of a database saw.
pub(super) fn quiet_poll_after(read: &Frame) -> Frame {
    let context = read.source.source_read_context().unwrap();
    let SourcePartition::InstanceLocal { epoch, .. } = &context.partition else { panic!("the read says who answered") };
    let (epoch, at) = (epoch.clone(), context.observed_until);
    let source = format!("{}-activity", context.target.engine());
    Frame {
        source: CollectionDescription {
            target: context.target,
            partition: context.partition,
            source: source.clone(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
                epoch,
                database_writable: context.database_writable,
                observed_from: at.clone(),
                observed_until: at.clone(),
                at,
                scope: MeasurementScope::Database,
                population: ActivityPopulation::ClientBackends,
                native_rows: 0,
                counted: Default::default(),
                observations: 0,
                coverage: StateSourceCoverage::collected(source, 0),
            }),
        },
        records: vec![],
    }
}

pub(super) fn frame(focus: &SourceReadFocus, execution: &LocalResourceReadScope) -> Frame {
    let (_, records) = query_compilation_evidence();
    let source = culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id;
    Frame {
        source: CollectionDescription {
            target: focus.target.clone(),
            partition: SourcePartition::Target,
            source: "fixture-source-read-compilation".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::source_read(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)),
                    records: records.len() as u32,
                    observed_from: "2020-01-01T12:00:02Z".into(),
                    observed_until: "2020-01-01T12:00:03Z".into(),
                    sources: vec![StateSourceCoverage::observed(source.into(), records.len() as u32, false)],
                },
                focus.question,
                focus.key().unwrap(),
                NativeReadContext {
                    target: focus.target.clone(),
                    partition: execution.partition.clone(),
                    database_writable: execution.database_writable,
                    observed_from: "2020-01-01T12:00:02Z".into(),
                    observed_until: "2020-01-01T12:00:03Z".into(),
                },
            ),
        },
        records,
    }
}

async fn fixture() -> Harness {
    fixture_with_fence(None).await
}

pub(super) async fn fixture_with_fence(fence: Option<&culprit_evidence::delivery::mutations::Fence>) -> Harness {
    let compiler = compiler_admission_investigation_fixture();
    let mut source = compiler.baseline_source;
    let CollectionTarget::Database(database) = &mut source.target else { panic!() };
    // Explicit source-owned fixture fact, present before its first native capture and all receipt creation.
    database.incarnation = Some("controlled-native-logical-query-store-database".into());
    configured_fixture(Frame { source, records: vec![compiler.baseline_record.record] }, fence).await
}

async fn configured_fixture(activity: Frame, fence: Option<&culprit_evidence::delivery::mutations::Fence>) -> Harness {
    let mut fixture = match fence {
        Some(fence) => Harness::with_archived_activity(activity, fence).await,
        None => Harness::with_activity(activity).await,
    };
    let scope = fixture.backend.activity.source.diagnostic_scope().unwrap();
    fixture.backend.recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::CompilationAdmission,
    ));
    fixture.backend.recipe.id = "fixture.focused-compiler-prerequisite".into();
    let RecipeAdmission::Measured(receipt) = &mut fixture.backend.recipe.admission else { panic!() };
    receipt.selector = fixture.backend.recipe.selector.clone();
    receipt.recipe_id = fixture.backend.recipe.id.clone();
    receipt.scope = scope.into();
    receipt.tested_budget.max_snapshot_rows = 64;
    receipt.tested_budget.page_rows = 64;
    let mut history = fixture.backend.recipe.clone();
    history.id = "fixture.automatic-compilation-history".into();
    history.selector = SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory).selector();
    let RecipeAdmission::Measured(receipt) = &mut history.admission else { panic!() };
    receipt.recipe_id = history.id.clone();
    receipt.selector = history.selector.clone();
    receipt.scope = RecipeCostScope::NativeRead(
        LocalResourceReadScope::from_context(&fixture.backend.activity.source.activity_read_context().unwrap())
            .unwrap()
            .into(),
    );
    fixture.backend.additional_recipes.push(history);
    fixture
}

/// What the server compiled comes after the gateways that a request waited for.
pub(super) async fn answered_gateways() -> Runtime {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    gateway_answer(&mut runtime).await;
    runtime
}

async fn gateway_answer(runtime: &mut Runtime) -> DiagnosticEpisode {
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: capture } = result.outcome else {
        panic!("a genuine bounded gateway answer")
    };
    runtime.finish(Outcome::FocusedComplete { result: capture }).await;
    let policies = runtime.policies();
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        1
    );
    runtime.reconcile().await;
    episode(runtime).await
}
async fn episode(runtime: &mut Runtime) -> DiagnosticEpisode {
    runtime
        .fixture
        .outbox
        .diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8)
        .await
        .unwrap()
        .checkpoints
        .into_iter()
        .flat_map(|checkpoint| checkpoint.episodes)
        .find(|episode| {
            matches!(
                episode.signal,
                DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission { .. }))
            )
        })
        .unwrap()
}

#[tokio::test]
async fn the_compile_history_answers_beside_the_gateway_report_with_the_queries_it_returned() {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    let original = gateway_answer(&mut runtime).await;
    assert!(
        original.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)).unwrap().needs_work()
    );
    assert_eq!(original.analysis, DiagnosticAnalysisStatus::Analyzed);
    assert!(runtime.enroll().await);
    let intents = runtime.fixture.journal.focused_intents().await.unwrap();
    let intent =
        intents.iter().find(|intent| matches!(intent.focus, DiagnosticFocus::SourceRead { .. })).unwrap().clone();
    let stage = intent.episode_stage_key().unwrap();
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    let Outcome::FocusedComplete { result: capture } = result.outcome else { panic!() };
    let control = runtime
        .fixture
        .outbox
        .diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    assert_eq!(control.parent, capture);
    assert_eq!(control.rows.len(), 1, "the answer is made from the returned queries");
    assert_eq!(control.source.observation.snapshot().unwrap().records, 1);
    let context = control.source.snapshot_read_context().unwrap();
    assert_eq!(context.partition, SourcePartition::Target);
    assert_eq!(context.database_writable, None);
    assert_eq!(
        episode(&mut runtime)
            .await
            .source_reads
            .get(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory))
            .unwrap()
            .clone()
            .state,
        SourceReadStageState::Collecting
    );
    runtime.finish(Outcome::FocusedComplete { result: capture.clone() }).await;
    let policies = runtime.policies();
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        1
    );
    let answered = episode(&mut runtime).await;
    assert_eq!(answered.report, original.report);
    assert_eq!(answered.analysis, original.analysis);
    assert_eq!(answered.first, original.first);
    let question = SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory);
    assert_eq!(answered.source_read_capture(question), Some(&capture));
    let SourceReadStageState::Answered { answer } = &answered.source_reads.get(question).unwrap().state else {
        panic!("a stored compile history has to answer")
    };
    let SourceReadAnswer::Mssql(MssqlAnswer::RecentCompilations(answer)) = answer.as_ref() else { panic!() };
    assert_eq!(answer.queries, 1);
    assert_eq!(
        runtime.fixture.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::Consumed
    );
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        0
    );
    runtime.reconcile().await;
    assert!(matches!(runtime.fixture.journal.focused_stage(&stage).await.unwrap(), Some(FocusedStage::Completed)));
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), [3; 5]);
}
