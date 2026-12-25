//! Synthetic structural receipts exercise binding only; no unit fixture qualifies native production work.
use super::{
    CollectionBudget, CollectionManifest, CollectionRequest, ComponentVersion, DiagnosticEpisode,
    DiagnosticInvestigationIntent, DiagnosticInvestigationLineage, FocusedRecipeKind, RecipeAdmission,
    RecipeDescriptor, RecipeSelector, actor, observe, owner_manifest, scenario,
};
use crate::telemetry::{DiagnosticFocusPlan, DiagnosticSignal};
use crate::telemetry::{EngineSignal, MssqlDiagnosticSignal};
use culprit_protocol::ActivityWaitClass;

fn memory_intent() -> (DiagnosticInvestigationIntent, DiagnosticEpisode, RecipeDescriptor, ComponentVersion) {
    let mut scenario = scenario();
    let mut row = actor();
    let wait = row.wait.as_mut().unwrap();
    wait.class = Some(ActivityWaitClass::ExecutionGrant);
    wait.identified_resources.clear();
    let baseline = super::super::request_memory::memory_frame(1, vec![row], true);
    let observed = observe(&baseline, None);
    let episode = observed
        .checkpoint
        .episodes
        .iter()
        .find(|episode| {
            matches!(
                episode.signal,
                DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::RequestMemory { .. }))
            )
        })
        .unwrap()
        .clone();
    let DiagnosticFocusPlan::Ready(focus) =
        episode.plan_focus(&baseline.0, &baseline.2[0].1, &baseline.2[0].0).unwrap()
    else {
        panic!()
    };
    scenario.recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::RequestMemory,
    ));
    scenario.receipt().selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::RequestMemory,
    ));
    scenario.receipt().scope = episode.scope.clone().into();
    let intent = DiagnosticInvestigationIntent::new(
        &episode,
        &scenario.recipe,
        *focus,
        &scenario.component,
        &CollectionBudget::default(),
    )
    .unwrap();
    (intent, episode, scenario.recipe, scenario.component)
}

#[test]
fn the_measured_question_selector_cannot_be_reinterpreted_under_the_same_recipe_identity() {
    let (intent, episode, mut recipe, component) = memory_intent();
    assert!(intent.matches_admission(&episode, &recipe, &component, &CollectionBudget::default()));
    let original_key = intent.qualification.key().unwrap();
    recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWait,
    ));
    assert!(!recipe.is_valid());
    assert!(!intent.matches_admission(&episode, &recipe, &component, &CollectionBudget::default()));
    let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { panic!() };
    receipt.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWait,
    ));
    assert_ne!(receipt.key().unwrap(), original_key, "the source's immutable measured approval includes its question");
    assert!(!intent.matches_admission(&episode, &recipe, &component, &CollectionBudget::default()));
}

#[test]
fn request_memory_lineage_reconstructs_only_its_exact_original_request_and_tested_budget() {
    let (intent, _, _, _) = memory_intent();
    let owner = DiagnosticInvestigationLineage::from_intent(&intent).unwrap();
    let mut request = CollectionRequest {
        subject: intent.subject(),
        selection: intent.selection().unwrap(),
        budget: intent.qualification.budget().clone(),
    };
    let mut manifest = CollectionManifest {
        investigation: Some(owner.clone()),
        request: request.clone(),
        ..owner_manifest(&scenario())
    };
    // The manifest helper's other native fields do not establish this owner relation.
    assert_eq!(manifest.investigation_intent().unwrap().unwrap().key().unwrap(), intent.key().unwrap());
    request.budget.max_queries += 1;
    assert!(!owner.matches_request(&request));
    manifest.request = request;
    assert!(manifest.investigation_intent().is_err());
    let mut changed = intent.focus.clone();
    changed.activity_participant_mut().unwrap().original.key.request.as_mut().unwrap().generation =
        "replaced-request".into();
    assert!(!owner.matches_intent(&changed, &intent));
}

#[test]
fn memory_stage_is_finite_and_recipe_or_receipt_versions_do_not_make_competing_questions() {
    let (intent, _, _, _) = memory_intent();
    let mut newer = intent.clone();
    newer.qualification.measured_mut().unwrap().recipe_version += 1;
    assert!(newer.is_valid());
    assert_ne!(newer.key().unwrap(), intent.key().unwrap());
    assert_eq!(newer.episode_stage_key().unwrap(), intent.episode_stage_key().unwrap());
    assert_ne!(scenario().intent().episode_stage_key().unwrap(), intent.episode_stage_key().unwrap());
}
