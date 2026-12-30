use super::*;
use crate::capture_fixtures::investigations::shared::shared_investigation_fixture;
use crate::capture_fixtures::mssql_test_ext::{ActivityWaitFocusMssqlTestExt, DiagnosticEpisodeMssqlTestExt};
use culprit_model::{
    error::ErrorDetail,
    error_detail::{CollectionStop, OutboxProblem},
};
use culprit_native_collector::collector::capture::{CollectionAdmissionWindow, ReadAdmission};
use culprit_protocol::{CollectionBudget, CollectionTarget, SourceWorkState, collector_fleet::ActivityPolicy};

#[tokio::test]
async fn an_admitted_shared_question_requires_its_sealed_owner_before_route_credentials_or_allocation() {
    let root = tempfile::tempdir().unwrap();
    let workspace_path = root.path().join("workspace");
    let workspace = Workspace::open_in(&workspace_path, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let route = fixture_collection_route(&workspace);
    let binding = culprit_native_collector::collector::outbox::CaptureRoute {
        id: &route.stored.id,
        generation: &route.stored.generation,
    };
    let fixture = shared_investigation_fixture();
    let CollectionTarget::Shared(member) = &fixture.owner_source.target else { panic!() };
    let (mut outbox, focus, native_calls) =
        retained_parent_for_route(&root.path().join("outbox"), Some(member.clone()), Some(binding)).await;
    let input = outbox
        .diagnostic_input(&focus.participant().parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    let TelemetryRecord::Activity(original) = &input.rows[0].row.record else { panic!() };
    let update = observe_diagnostic_activity(
        &input.source,
        &input.parent,
        &[DiagnosticActivityRow { reference: &input.rows[0].reference, observation: original }],
        None,
        &ActivityPolicy::default(),
        &focus.participant().original_observed_at,
    )
    .unwrap();
    let mut matching = update.checkpoint.episodes.iter().filter(|episode| episode.matches_page_wait_focus(&focus));
    let episode = matching.next().expect("the original page-wait focus selects its exact native episode");
    assert!(matching.next().is_none(), "one original focus cannot select multiple native episodes");
    let recipe = &fixture.investigation.recipe;
    let RecipeAdmission::Measured(receipt) = &recipe.admission else { panic!() };
    let Some(owner) = &fixture.investigation.intent.shared_owner else { panic!() };
    let intent = DiagnosticInvestigationIntent::new_shared(
        episode,
        recipe,
        focus.into_diagnostic_focus(),
        &receipt.component,
        &CollectionBudget::default(),
        DiagnosticSharedOwner { source: &fixture.owner_source, row: &fixture.owner_record, reference: owner },
    )
    .unwrap();
    let request = CollectionRequest {
        subject: intent.subject(),
        selection: intent.selection().unwrap(),
        budget: intent.qualification.budget().clone(),
    };
    let admitted = FleetSourceAdmission {
        start: ReadAdmission::granted(
            CollectionAdmissionWindow::new(tokio::time::Instant::now(), &request.budget).unwrap(),
        ),
        route_revision: Some(route.revision.clone()),
        investigation: Some(intent),
        profile: None,
        definitions: None,
        statements: None,
        when_busy: Default::default(),
    };
    let connections = workspace.connections();
    let selected = connections.select(&route.name).unwrap();
    let outcome = workspace
        .collect_into_outbox_admitted(&selected, request.clone(), &mut outbox, &CancellationToken::new(), &admitted)
        .await;
    let error = outcome.result.unwrap_err();
    assert_eq!(
        error.detail,
        Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)),
        "a structurally matching owner is not an authenticated retained artifact"
    );
    assert_eq!(outcome.source_work, SourceWorkState::NotStarted);
    assert!(outcome.attempt.is_none());
    assert!(!workspace.collection_admission_path().exists());
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 1);
    assert_eq!(native_calls.load(Ordering::SeqCst), 2);

    let output = root.path().join("shared-focus-output");
    let error = workspace.collect_once(&selected, request, &output, &CancellationToken::new()).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
    assert!(!output.exists());
    assert!(!workspace.collection_admission_path().exists());
}
