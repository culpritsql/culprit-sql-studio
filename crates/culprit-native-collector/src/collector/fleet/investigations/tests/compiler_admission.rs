//! Real durable admission and offline consumption over synthetic compiler evidence; never production qualification.

use crate::capture_fixtures::mssql_test_ext::{ActivityCompilationAdmissionFocusResult, MssqlDiagnosticSignal};
use culprit_core::telemetry::EngineDiagnosis;
use culprit_core::telemetry::EngineSignal;
use culprit_core::telemetry::NativeDataset;
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::focus::{CompilationAdmissionMembership, FocusSourceState};

use super::{
    runtime::Runtime,
    support::{Frame, Harness},
};
use crate::capture_fixtures::investigations::compiler_admission::compiler_admission_evidence;
use crate::capture_fixtures::investigations::compiler_admission::compiler_admission_investigation_fixture;
use crate::collector::diagnostics::analyze_pending;
use crate::collector::fleet::journal::FocusedStage;
use crate::collector::fleet::scheduler::Outcome;
use crate::collector::outbox::DiagnosticInputState;
use culprit_core::telemetry::*;
use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity};
use culprit_protocol::{
    CollectionStatus, DiagnosticAnalysisStatus, DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue,
};
use tokio_util::sync::CancellationToken;

pub(super) fn focused_frame(
    selected: &SnapshotSelectionFocus,
    native_gateways: Option<&[culprit_core::Observation]>,
) -> Frame {
    let focus = selected.participant();
    let (_, mut records) = compiler_admission_evidence();
    if let Some(gateways) = native_gateways {
        records.retain(|row| {
            matches!(
                row,
                TelemetryRecord::Operational(culprit_core::Observation {
                    body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::mssql_test_ext::MssqlFact::CompilerWaiter(_)
                    )),
                    ..
                })
            )
        });
        records.extend(gateways.iter().cloned().map(TelemetryRecord::Operational));
    }
    let at = (chrono::DateTime::parse_from_rfc3339(&focus.original_observed_at).unwrap()
        + chrono::Duration::seconds(1))
    .to_rfc3339();
    let mut gateways = 0;
    for record in &mut records {
        let TelemetryRecord::Operational(row) = record else { panic!() };
        match &mut row.body {
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::mssql_test_ext::MssqlFact::CompilerWaiter(waiter),
            )) => {
                waiter.request = focus.original.clone();
                waiter.observed_at = at.clone();
                row.key = waiter.key().unwrap();
            }
            culprit_core::ObservationBody::CounterSet(_) => gateways += 1,
            _ => panic!(),
        }
    }
    Frame {
        source: CollectionDescription {
            target: focus.target.clone(),
            partition: focus.partition.clone(),
            source: culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
                    observed_from: at.clone(),
                    observed_until: at.clone(),
                    records: records.len() as u32,
                    sources: vec![StateSourceCoverage::collected(
                        culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id.into(),
                        records.len() as u32,
                    )],
                },
                culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::mssql_test_ext::MssqlFact::FocusedCompilationAdmissionScope {
                        result: Box::new(ActivityCompilationAdmissionFocusResult {
                            focus: focus.clone(),
                            observed_from: at.clone(),
                            observed_until: at,
                            source: FocusSourceState::Matched,
                            membership: CompilationAdmissionMembership::Observed,
                            gateways,
                            // The server has forgotten what they ran.
                            waiters: selected.others().map(|asked| focus.take_answers(asked, vec![], vec![])),
                        }),
                    },
                ),
            ),
        },
        records,
    }
}

async fn fixture() -> Harness {
    let mut fixture = Harness::new(1).await;
    let compiler = compiler_admission_investigation_fixture();
    fixture.backend.activity =
        Frame { source: compiler.baseline_source, records: vec![compiler.baseline_record.record] };
    fixture.backend.recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::CompilationAdmission,
    ));
    fixture.backend.recipe.id = "synthetic.focused-compiler-admission".into();
    let RecipeAdmission::Measured(receipt) = &mut fixture.backend.recipe.admission else { panic!() };
    receipt.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::CompilationAdmission,
    ));
    receipt.recipe_id = fixture.backend.recipe.id.clone();
    receipt.scope = fixture.backend.activity.source.diagnostic_scope().unwrap().into();
    receipt.tested_budget.max_snapshot_rows = 64;
    receipt.tested_budget.page_rows = 64;
    fixture
}

#[tokio::test]
async fn an_admitted_compiler_waiter_retains_original_incident_and_all_gateway_receipts_after_consumption() {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    assert!(runtime.enroll().await);
    let intents = runtime.fixture.journal.focused_intents().await.unwrap();
    let [intent] = intents.as_slice() else { panic!() };
    let intent = intent.clone();
    assert_eq!(
        intent.focus.selector(),
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::CompilationAdmission
        ))
    );
    let parent = intent.focus.parent().clone();
    let original = runtime.fixture.outbox.diagnostic_evidence(&parent).await.unwrap();
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    let Outcome::FocusedComplete { result: capture } = result.outcome else { panic!() };
    runtime.finish(Outcome::FocusedComplete { result: capture.clone() }).await;
    let policies = runtime.policies();
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        1
    );
    let revisions = runtime.revisions(&capture.capture).await;
    let revision = revisions.iter().find(|revision| revision.episode.id == intent.episode_id).unwrap();
    assert_eq!(revision.episode.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(revision.episode.analysis, DiagnosticAnalysisStatus::Analyzed);
    assert!(revision.episode.recovery.is_none());
    assert_eq!(revision.episode.latest, parent);
    let Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::CompilationAdmission { report }))) =
        &revision.episode.report
    else {
        panic!()
    };
    assert!(!report.gateways.is_empty());
    assert!(revision.inputs.contains(&report.observation));
    assert!(report.gateways.iter().all(|reference| revision.inputs.contains(reference)));
    assert!(revision.inputs.contains(&parent));
    assert_eq!(runtime.fixture.outbox.diagnostic_evidence(&parent).await.unwrap(), original);
    assert_eq!(
        runtime.fixture.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::Consumed
    );
    runtime.reconcile().await;
    assert!(matches!(
        runtime.fixture.journal.focused_stage(&intent.episode_stage_key().unwrap()).await.unwrap(),
        Some(FocusedStage::Completed)
    ));
    assert!(!runtime.enroll().await, "the same original compiler incident must not spin completed questions");
    assert_eq!(runtime.native_calls(), [2; 5]);
}

#[tokio::test]
async fn unqualified_cost_never_dispatches_the_compiler_followup() {
    let mut fixture = fixture().await;
    fixture.backend.recipe.admission = RecipeAdmission::Unqualified;
    let mut runtime = Runtime::from_fixture(fixture).await;
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), [1; 5]);
    let checkpoints =
        runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8).await.unwrap();
    assert!(checkpoints.checkpoints.iter().flat_map(|checkpoint| &checkpoint.episodes).any(|episode| matches!(
        episode.signal,
        DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission { .. }))
    ) && episode.issue
        == Some(DiagnosticAnalysisIssue::CostUnqualified)));
}
