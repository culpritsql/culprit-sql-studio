use super::*;
use crate::NewConnection;
use culprit_collector_host::analytical::test_support::{QualificationFixture, QualificationFixtureCase};
use culprit_core::engine_ids;
use culprit_core::{AuthKind, Error, RecipeQualificationState};
use std::{path::Path, sync::Arc};

fn registration(fixture: &QualificationFixture) -> ProviderRegistration {
    let registration = ProviderRegistration::new(
        engine_ids::MSSQL,
        Arc::new(|_, _context| Err(Error::internal("ordinary provider must not run during qualification"))),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        vec![fixture.recipe.clone()],
    )
    .unwrap();
    let source = fixture.clone();
    let issuer = fixture.clone();
    registration.with_native_qualification_issuer(
        Arc::new(move |spec, request| {
            assert_eq!(spec.engine, Some(engine_ids::MSSQL));
            assert!(source.source.matches_request(request).is_ok());
            Ok(source.telemetry_source())
        }),
        Arc::new(move |evidence| issuer.assess(evidence)),
    )
}

fn workspace(root: &Path, fixture: &QualificationFixture) -> Workspace {
    Workspace::open_in(root, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine_ids::MSSQL, registration(fixture))
        .unwrap()
}

fn saved(workspace: &Workspace, name: &str) {
    workspace
        .add_connection(NewConnection {
            name: name.into(),
            input: "mssql://reader@fixture.invalid/sample".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
}

fn measured(workspace: &Workspace, name: &str) -> bool {
    matches!(workspace.telemetry_recipes(name).unwrap()[0].admission, RecipeAdmission::Measured(_))
}

#[tokio::test]
async fn trusted_issuer_without_an_independent_native_acceptance_policy_cannot_install() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::new(QualificationFixtureCase::Approve);
    let ws = workspace(root.path(), &fixture);
    saved(&ws, "measured");
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    assert!(
        ws.qualify_recipe(
            "measured",
            &fixture.recipe.id,
            fixture.request(),
            &mut outbox,
            &CollectionCancellation::default()
        )
        .await
        .is_err()
    );
    assert!(fixture.closed());
    assert!(!measured(&ws, "measured"));
    assert!(
        ws.recipe_qualification_status("measured", &outbox.delivery(), &CollectionCancellation::default())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn unconfirmed_qualification_preserves_durable_source_debt_and_cannot_dispatch_a_replacement() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::new(QualificationFixtureCase::Unconfirmed);
    let ws = workspace(root.path(), &fixture);
    saved(&ws, "measured");
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    let summary = ws
        .qualify_recipe(
            "measured",
            &fixture.recipe.id,
            fixture.request(),
            &mut outbox,
            &CollectionCancellation::default(),
        )
        .await
        .unwrap();
    assert_eq!(summary.state, RecipeQualificationState::Refused);
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
    assert!(!measured(&ws, "measured"));
    ws.revoke_recipe_qualification("measured", &fixture.recipe.id, &outbox.delivery()).await.unwrap();
    let error = ws
        .qualify_recipe(
            "measured",
            &fixture.recipe.id,
            fixture.request(),
            &mut outbox,
            &CollectionCancellation::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(fixture.opens(), 1);
    assert_eq!(fixture.assessments(), 0);
}
