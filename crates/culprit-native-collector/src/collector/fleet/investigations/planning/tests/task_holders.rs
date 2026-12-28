use super::*;
use crate::capture_fixtures::mssql_test_ext::{DiagnosticEpisodeMssqlTestExt, MssqlDiagnosticSignal};
use crate::collector::fleet::investigations::tests::page_task_holders::{paired_harness, task_episode};
use culprit_core::telemetry::EngineFocus;
use culprit_core::telemetry::EngineSignal;
use culprit_protocol::batch_id;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn a_task_point_prepares_only_its_holder_question_from_the_two_exact_original_receipts() {
    let mut harness = paired_harness().await;
    let episode = task_episode(&harness).await;
    assert_eq!(
        roster(&episode),
        [EpisodeQuestion::Primary(RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageTaskHolders
        )))]
    );
    let before = harness.backend.calls.opened.load(Ordering::SeqCst);
    let prepared = harness.prepare(&CancellationToken::new()).await.unwrap();
    let [candidate] = prepared.as_slice() else { panic!("one native task question") };
    let DiagnosticFocus::Engine(EngineFocus::Mssql(
        crate::capture_fixtures::mssql_test_ext::MssqlDiagnosticFocus::PageTaskHolders { focus },
    )) = &candidate.intent.focus
    else {
        panic!()
    };
    assert!(episode.matches_page_task_holder_focus(focus.as_ref()));
    assert_eq!(candidate.job.cooldown_seconds, 60);
    assert_eq!(harness.backend.calls.opened.load(Ordering::SeqCst), before);
    assert!(harness.journal.focused_intents().await.unwrap().is_empty(), "preparation is not enrollment");
}

#[tokio::test]
async fn task_cost_unknown_route_and_stricter_budget_are_withheld_before_native_dispatch() {
    for reason in ["cost", "route", "budget"] {
        let mut harness = paired_harness().await;
        match reason {
            "cost" => harness.backend.recipe.admission = RecipeAdmission::Unqualified,
            "route" => harness.backend.changed.store(true, Ordering::SeqCst),
            _ => harness.inventory.targets[0].schedules[0].budget.max_queries = 1,
        }
        let before = harness.backend.calls.opened.load(Ordering::SeqCst);
        assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty(), "{reason}");
        assert_eq!(harness.backend.calls.opened.load(Ordering::SeqCst), before, "{reason}");
        assert_eq!(harness.backend.verified.load(Ordering::SeqCst), 0, "{reason}");
        assert!(harness.journal.focused_intents().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn missing_original_task_page_never_chooses_a_current_actor_or_opens_a_source() {
    let mut harness = paired_harness().await;
    let mut episode = task_episode(&harness).await;
    let DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { page, .. })) =
        &mut episode.signal
    else {
        panic!()
    };
    page.capture.observation_id = "unavailable-original-task-page".into();
    page.batch_id = batch_id(&page.capture.observation_id, page.stream).unwrap();
    let original_page = page.as_ref().clone();
    episode.first = original_page.clone();
    episode.latest = original_page;
    episode.id = episode.expected_id().unwrap();
    assert!(episode.is_valid());
    let round = harness.bindings.search_time.begin(Duration::MAX);
    let mut evidence = EvidencePlanner {
        backend: &harness.backend,
        journal: &harness.journal,
        recovery: None,
        round: &round,
        polls: BTreeMap::new(),
        execution_owners: BTreeMap::new(),
    };
    let focus = evidence
        .focus(
            &mut harness.outbox,
            &harness.inventory.targets[0],
            &episode,
            harness.bindings.get("target").unwrap(),
            EpisodeQuestion::Primary(RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageTaskHolders,
            ))),
        )
        .await;
    assert!(matches!(focus, Err(Unasked::Never(DiagnosticAnalysisIssue::EvidenceUnavailable))));
    assert_eq!(harness.backend.calls.opened.load(Ordering::SeqCst), 0);
    assert_eq!(harness.backend.verified.load(Ordering::SeqCst), 0);
}
