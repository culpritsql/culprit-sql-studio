use super::*;
use crate::collector::fleet::investigations::tests::page_writers;
use culprit_core::telemetry::EngineDiagnosis;
use culprit_model::plan::digest;
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_protocol::{SourcePartition, batch_id};
use tokio_util::sync::CancellationToken;

async fn mapped_episode(harness: &Harness) -> DiagnosticEpisode {
    let checkpoints = harness.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    checkpoints
        .checkpoints
        .into_iter()
        .flat_map(|checkpoint| checkpoint.episodes)
        .find(|episode| {
            matches!(
                episode.report,
                Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageWait { .. })))
            )
        })
        .unwrap()
}

#[tokio::test]
async fn a_mapping_receipt_and_original_frame_are_authenticated_before_the_writer_cost_or_native_source() {
    let mut harness = page_writers::mapped_harness().await;
    let original = mapped_episode(&harness).await;
    let before = native_calls(&harness);
    let costs = harness.backend.verified.load(Ordering::SeqCst);
    let round = harness.bindings.search_time.begin(Duration::MAX);
    let mut evidence = EvidencePlanner {
        backend: &harness.backend,
        journal: &harness.journal,
        recovery: None,
        round: &round,
        population_frames: BTreeMap::new(),
        execution_owners: BTreeMap::new(),
    };
    let mut forged = original.clone();
    let Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageWait { observation, .. }))) =
        &mut forged.report
    else {
        panic!()
    };
    observation.payload_sha256 = digest(b"different mapped page receipt").into();
    let result = evidence
        .focus(
            &mut harness.outbox,
            &harness.inventory.targets[0],
            &forged,
            harness.bindings.get("target").unwrap(),
            EpisodeQuestion::Primary(RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitWriters,
            ))),
        )
        .await;
    assert!(matches!(result, Err(Unasked::Failed(_))));
    assert_eq!(harness.backend.verified.load(Ordering::SeqCst), costs);
    assert_eq!(native_calls(&harness), before);
    assert!(harness.journal.focused_intents().await.unwrap().is_empty());
}

#[tokio::test]
async fn unavailable_archived_page_evidence_withholds_the_optional_stage_without_native_work() {
    let mut harness = page_writers::mapped_harness().await;
    let mut episode = mapped_episode(&harness).await;
    let Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageWait { observation, .. }))) =
        &mut episode.report
    else {
        panic!()
    };
    observation.capture.observation_id = "unavailable-original-page-capture".into();
    observation.batch_id = batch_id(&observation.capture.observation_id, observation.stream).unwrap();
    assert!(episode.is_valid());
    let round = harness.bindings.search_time.begin(Duration::MAX);
    let mut evidence = EvidencePlanner {
        backend: &harness.backend,
        journal: &harness.journal,
        recovery: None,
        round: &round,
        population_frames: BTreeMap::new(),
        execution_owners: BTreeMap::new(),
    };
    let before = native_calls(&harness);
    let focus = evidence
        .focus(
            &mut harness.outbox,
            &harness.inventory.targets[0],
            &episode,
            harness.bindings.get("target").unwrap(),
            EpisodeQuestion::Primary(RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitWriters,
            ))),
        )
        .await;
    assert!(matches!(focus, Err(Unasked::Never(DiagnosticAnalysisIssue::EvidenceUnavailable))));
    assert_eq!(native_calls(&harness), before);
    assert!(harness.journal.focused_intents().await.unwrap().is_empty());
}

#[tokio::test]
async fn no_writer_recipe_or_wrong_cost_selector_can_borrow_the_mapping_approval() {
    for policy in ["missing", "unqualified", "selector", "cost", "generation", "budget"] {
        let mut harness = page_writers::mapped_harness().await;
        let backend = &mut harness.backend;
        let writer = &mut backend.additional_recipes[0];
        match policy {
            "missing" => backend.additional_recipes.clear(),
            "unqualified" => writer.admission = RecipeAdmission::Unqualified,
            "selector" => {
                writer.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                    culprit_mssql_portable::capture::MssqlFocusedRecipeKind::CompilationAdmission,
                ));
                let RecipeAdmission::Measured(receipt) = &mut writer.admission else { panic!() };
                receipt.selector = writer.selector.clone();
            }
            "cost" => {
                let RecipeAdmission::Measured(receipt) = &mut writer.admission else { panic!() };
                receipt.evidence.payload_sha256 = digest(b"wrong independent writer experiment").into();
            }
            "generation" => {
                let RecipeAdmission::Measured(receipt) = &mut writer.admission else { panic!() };
                let RecipeCostScope::Activity(scope) = &mut receipt.scope else { panic!() };
                scope.native_epoch = Some("another-native-generation".into());
                let SourcePartition::InstanceLocal { epoch, .. } = &mut scope.partition else { panic!() };
                *epoch = scope.native_epoch.clone();
            }
            _ => harness.inventory.targets[0].schedules[0].budget.max_queries = 1,
        }
        let before = native_calls(&harness);
        let costs = harness.backend.verified.load(Ordering::SeqCst);
        assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty(), "{policy}");
        // Corrupt evidence is never treated as ordinary unavailability. Two questions need it.
        assert_eq!(failed_questions(&harness.outbox), if policy == "cost" { 2 } else { 0 }, "{policy}");
        assert_eq!(native_calls(&harness), before, "{policy}");
        assert_eq!(harness.backend.verified.load(Ordering::SeqCst), costs, "{policy}");
        assert!(harness.journal.focused_intents().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn cancellation_before_or_during_writer_cost_verification_never_enrolls_or_dispatches_a_source() {
    for during_verification in [false, true] {
        let mut harness = page_writers::mapped_harness().await;
        let cancellation = CancellationToken::new();
        if during_verification {
            harness.backend.cancel = Some(cancellation.clone());
        } else {
            cancellation.cancel();
        }
        let before = native_calls(&harness);
        assert!(harness.prepare(&cancellation).await.unwrap().is_empty());
        assert_eq!(native_calls(&harness), before);
        assert!(harness.journal.focused_intents().await.unwrap().is_empty());
    }
}

fn native_calls(harness: &Harness) -> [usize; 5] {
    let calls = &harness.backend.calls;
    [&calls.captured, &calls.opened, &calls.observed, &calls.verified, &calls.closed]
        .map(|count| count.load(Ordering::SeqCst))
}
