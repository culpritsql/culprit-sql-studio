use super::*;
use crate::NewConnection;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{
    AuthKind,
    error::{Error, ErrorCode},
};
use culprit_native_collector::collector::analytical::test_support::QualificationFixture;
use culprit_native_collector::collector::analytical::test_support::QualificationFixtureCase;
use culprit_portable_roster::engine_ids;
use culprit_protocol::OutboxCaptureState;
use culprit_protocol::RecipeQualificationState;
use std::{path::Path, sync::Arc};

fn registration(fixture: &QualificationFixture, verifier: bool) -> ProviderRegistration {
    let mut registration = ProviderRegistration::new(
        engine_ids::MSSQL,
        Arc::new(|_, _context| Err(Error::internal("ordinary provider must not run during qualification"))),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        vec![fixture.recipe.clone()],
    )
    .unwrap();
    if verifier {
        registration = registration.with_builtin_safety(fixture.component.clone(), Arc::new(|_| Ok(false))).unwrap();
    }
    let source = fixture.clone();
    let issuer = fixture.clone();
    registration
        .with_native_qualification_issuer(
            Arc::new(move |spec, request| {
                assert_eq!(spec.engine, Some(engine_ids::MSSQL));
                assert!(source.source.matches_request(request).is_ok());
                Ok(source.telemetry_source())
            }),
            Arc::new(move |evidence| issuer.assess(evidence)),
        )
        .unwrap()
}
fn workspace(root: &Path, fixture: &QualificationFixture, verifier: bool) -> Workspace {
    Workspace::open_in(root, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine_ids::MSSQL, registration(fixture, verifier))
        .unwrap()
}
fn saved(workspace: &Workspace, name: &str) {
    workspace
        .connections()
        .add(NewConnection {
            name: name.into(),
            input: "mssql://reader@fixture.invalid/sample".into(),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
}
fn measured(workspace: &Workspace, name: &str) -> bool {
    matches!(workspace.connections().telemetry_recipes(name).unwrap()[0].admission, RecipeAdmission::Measured(_))
}
async fn install(workspace: &Workspace, outbox: &mut Outbox, fixture: &QualificationFixture) {
    let report = workspace
        .qualify_recipe(
            &workspace.connections().select("measured").unwrap(),
            &fixture.recipe.id,
            fixture.request(),
            outbox,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        report.state,
        RecipeQualificationState::Installed,
        "qualification gaps {:?}, queries {:?}, opens {}, pages {}, closes {}, assessments {}",
        report.gaps,
        report.source_queries,
        fixture.opens(),
        fixture.pages(),
        fixture.closed(),
        fixture.assessments()
    );
}

#[tokio::test]
async fn live_issuance_changes_only_the_original_saved_connection_and_restart_reauthenticates_the_same_artifact() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::new(QualificationFixtureCase::Approve);
    let ws = workspace(root.path(), &fixture, true);
    saved(&ws, "measured");
    saved(&ws, "same-engine");
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    let before = ws.connections().saved_route("measured").unwrap();
    install(&ws, &mut outbox, &fixture).await;
    assert!(fixture.closed());
    assert_eq!((fixture.opens(), fixture.assessments()), (1, 1));
    assert!(measured(&ws, "measured"));
    assert!(!measured(&ws, "same-engine"));
    assert!(ws.connections().require_current_route(&before).is_err());
    let routes = ws.connections().durable_routes();
    assert_eq!(ws.store.get("measured").unwrap().generation, before.stored.generation);
    assert!(routes.lock_current(&before).is_err(), "a qualification-only change must fence durable publication");
    let approved = ws.connections().saved_route("measured").unwrap();
    assert!(routes.lock_current(&approved).is_ok());
    drop(routes);
    let receipt = match &ws.connections().telemetry_recipes("measured").unwrap()[0].admission {
        RecipeAdmission::Measured(receipt) => receipt.as_ref().clone(),
        _ => panic!(),
    };
    assert_eq!(
        receipt.evidence.capture.observation_id,
        ws.recipe_qualification_status("measured", &outbox.delivery(), &CancellationToken::new()).await.unwrap()[0]
            .capture
            .as_ref()
            .unwrap()
            .observation_id
    );
    drop(ws);
    drop(outbox);
    let ws = workspace(root.path(), &fixture, true);
    assert!(!measured(&ws, "measured"), "a fresh workspace never trusts serialized receipts as an installed cache");
    let mut outbox = Outbox::open(crate::capture_fixture_roster(), &root.path().join("outbox")).unwrap();
    outbox.recover().await.unwrap();
    ws.restore_qualifications(&outbox.delivery(), Default::default(), &CancellationToken::new()).await.unwrap();
    assert!(measured(&ws, "measured"));
    assert!(!measured(&ws, "same-engine"));
    assert_eq!(ws.connections().saved_route("measured").unwrap().revision, approved.revision);
    assert_eq!(fixture.opens(), 1, "cold activation performs no native/provider work");
}

#[tokio::test]
async fn revoke_between_verified_restore_and_cache_publish_fences_the_old_route_and_cannot_resurrect_after_reinstall() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::new(QualificationFixtureCase::Approve);
    let ws = workspace(root.path(), &fixture, true);
    saved(&ws, "measured");
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    install(&ws, &mut outbox, &fixture).await;
    let ready = ws
        .read_qualification_bindings(&outbox.delivery(), Default::default(), &CancellationToken::new())
        .await
        .unwrap();
    let old = ws.connections().saved_route("measured").unwrap();
    outbox.revoke_qualification("measured", &fixture.recipe.id).await.unwrap();
    ws.qualification_bindings.replace(ready).unwrap();
    assert!(!measured(&ws, "measured"));
    assert!(ws.connections().provider_at_route(&old).await.is_err());
    assert_eq!(fixture.opens(), 1);
    install(&ws, &mut outbox, &fixture).await;
    assert_ne!(ws.connections().saved_route("measured").unwrap().revision, old.revision);
    assert!(ws.connections().provider_at_route(&old).await.is_err());
    assert!(measured(&ws, "measured"));
}

#[tokio::test]
async fn changed_saved_route_or_selected_component_cannot_borrow_another_native_approval() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::new(QualificationFixtureCase::Approve);
    let ws = workspace(root.path(), &fixture, true);
    saved(&ws, "measured");
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    install(&ws, &mut outbox, &fixture).await;
    let original = ws.store.get("measured").unwrap();
    let mut stored = original.clone();
    stored.host = "changed-route.invalid".into();
    ws.store.put("measured", stored).unwrap();
    assert!(!measured(&ws, "measured"));
    ws.restore_qualifications(&outbox.delivery(), Default::default(), &CancellationToken::new()).await.unwrap();
    assert!(!measured(&ws, "measured"));
    let summary =
        ws.recipe_qualification_status("measured", &outbox.delivery(), &CancellationToken::new()).await.unwrap();
    assert_eq!(summary[0].state, RecipeQualificationState::Refused);
    assert!(summary[0].gaps.contains(&culprit_protocol::RecipeQualificationGap::ConnectionChanged));
    ws.store.put("measured", original).unwrap();
    let mut another = fixture.clone();
    another.component.revision = Some("another-native-build".into());
    let other = workspace(root.path(), &another, true);
    other.restore_qualifications(&outbox.delivery(), Default::default(), &CancellationToken::new()).await.unwrap();
    assert!(!measured(&other, "measured"));
    assert_eq!(fixture.opens(), 1);
}

#[tokio::test]
async fn a_connection_whose_engine_is_not_installed_ends_no_restore() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::new(QualificationFixtureCase::Approve);
    let ws = workspace(root.path(), &fixture, true);
    saved(&ws, "measured");
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    install(&ws, &mut outbox, &fixture).await;
    let without = Workspace::open_in(root.path(), Arc::new(culprit_model::Roster::new([], &[]).unwrap()));
    without.store.get("measured").unwrap();
    let (delivery, going) = (outbox.delivery(), CancellationToken::new());
    let restored = without.read_qualification_bindings(&delivery, Default::default(), &going);
    assert!(restored.await.unwrap().is_empty());
    let restored = ws.read_qualification_bindings(&delivery, Default::default(), &going);
    assert_eq!(restored.await.unwrap().len(), 1);
}

#[tokio::test]
async fn removed_or_renamed_connections_still_allow_inspection_and_revoke_without_permanent_pins() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::new(QualificationFixtureCase::Approve);
    let ws = workspace(root.path(), &fixture, true);
    saved(&ws, "measured");
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    install(&ws, &mut outbox, &fixture).await;
    ws.connections().rename("measured", "renamed").unwrap();
    assert!(!measured(&ws, "renamed"));
    let summary =
        ws.recipe_qualification_status("measured", &outbox.delivery(), &CancellationToken::new()).await.unwrap();
    assert_eq!(summary[0].state, RecipeQualificationState::Refused);
    ws.connections().remove("renamed").unwrap().report_retirement.unwrap();
    assert!(ws.revoke_recipe_qualification("measured", &fixture.recipe.id, &outbox.delivery()).await.unwrap());
    assert_eq!(
        ws.recipe_qualification_status("measured", &outbox.delivery(), &CancellationToken::new()).await.unwrap()[0]
            .state,
        RecipeQualificationState::Revoked
    );
}

#[tokio::test]
async fn trusted_issuer_without_an_independent_native_acceptance_policy_cannot_install() {
    assert_approval_withheld(QualificationFixtureCase::Approve, false).await;
}

#[tokio::test]
async fn compilation_client_accounting_alone_cannot_qualify_the_native_reader() {
    assert_approval_withheld(QualificationFixtureCase::ClientAccountingOnly, true).await;
}

async fn assert_approval_withheld(case: QualificationFixtureCase, verifier: bool) {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::new(case);
    let ws = workspace(root.path(), &fixture, verifier);
    saved(&ws, "measured");
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    assert!(
        ws.qualify_recipe(
            &ws.connections().select("measured").unwrap(),
            &fixture.recipe.id,
            fixture.request(),
            &mut outbox,
            &CancellationToken::new(),
        )
        .await
        .is_err()
    );
    assert!(fixture.closed());
    assert_eq!((fixture.opens(), fixture.assessments()), (1, 1));
    assert!(!measured(&ws, "measured"));
    assert!(
        ws.recipe_qualification_status("measured", &outbox.delivery(), &CancellationToken::new())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn unconfirmed_qualification_preserves_durable_source_debt_and_cannot_dispatch_a_replacement() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::new(QualificationFixtureCase::Unconfirmed);
    let ws = workspace(root.path(), &fixture, true);
    saved(&ws, "measured");
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    let summary = ws
        .qualify_recipe(
            &ws.connections().select("measured").unwrap(),
            &fixture.recipe.id,
            fixture.request(),
            &mut outbox,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(summary.state, RecipeQualificationState::Refused);
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
    assert!(!measured(&ws, "measured"));
    ws.revoke_recipe_qualification("measured", &fixture.recipe.id, &outbox.delivery()).await.unwrap();
    let error = ws
        .qualify_recipe(
            &ws.connections().select("measured").unwrap(),
            &fixture.recipe.id,
            fixture.request(),
            &mut outbox,
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(fixture.opens(), 1);
    assert_eq!(fixture.assessments(), 0);
}

#[tokio::test]
async fn corrupted_original_or_cancelled_restore_withholds_the_complete_cache_without_new_native_work() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::new(QualificationFixtureCase::Approve);
    let ws = workspace(root.path(), &fixture, true);
    saved(&ws, "measured");
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    install(&ws, &mut outbox, &fixture).await;
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    assert_eq!(
        CollectionStop::from_error(
            &ws.restore_qualifications(&outbox.delivery(), Default::default(), &cancellation).await.unwrap_err()
        ),
        CollectionStop::Cancelled
    );
    assert!(!measured(&ws, "measured"));
    let id = ws.recipe_qualification_status("measured", &outbox.delivery(), &CancellationToken::new()).await.unwrap()
        [0]
    .capture
    .as_ref()
    .unwrap()
    .observation_id
    .clone();
    let body = root.path().join("outbox/captures").join(id).join("operational-samples.jsonl");
    let directory = body.parent().unwrap();
    let manifest: CollectionManifest =
        serde_json::from_slice(&std::fs::read(directory.join("manifest.json")).unwrap()).unwrap();
    std::fs::write(directory.join(&manifest.files[0].file), b"changed-original").unwrap();
    assert!(
        ws.restore_qualifications(&outbox.delivery(), Default::default(), &CancellationToken::new()).await.is_err()
    );
    assert!(!measured(&ws, "measured"));
    assert_eq!(fixture.opens(), 1);
    assert_eq!(outbox.status(10, None).await.unwrap().entries[0].state, OutboxCaptureState::Quarantined);
}

fn with_explicit_optional_tls(ws: &Workspace) {
    saved(ws, "measured");
    ws.store
        .update("measured", |row| {
            row.options.insert("encrypt".into(), "false".into());
        })
        .unwrap();
}

fn harden_tls_on_next_snapshot(ws: &std::rc::Rc<Workspace>) {
    let writer = ws.clone();
    crate::connection::route_change_test::change_once(move || {
        writer
            .connections()
            .set_settings(
                "measured",
                &crate::ConnectionSettings {
                    environment: culprit_model::Environment::Development,
                    security: Some(culprit_protocol::ConnectionSecurity {
                        mode: Some("strict".into()),
                        ..Default::default()
                    }),
                },
            )
            .unwrap();
    });
}

#[tokio::test]
async fn measured_profile_refuses_tls_hardening_after_profile_validation() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let registration =
        registration(&fixture, true).with_profile_selectors(vec![fixture.recipe.selector.clone()]).unwrap();
    let ws = std::rc::Rc::new(
        Workspace::open_in(root.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_provider(engine_ids::MSSQL, registration)
            .unwrap(),
    );
    with_explicit_optional_tls(&ws);
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    install(&ws, &mut outbox, &fixture).await;
    let connections = ws.connections();
    let RecipeAdmission::Measured(receipt) = &ws.connections().telemetry_recipes("measured").unwrap()[0].admission
    else {
        panic!("the original route must have an active measured receipt");
    };
    let request = fixture.request();
    let profile = SourceProfileAdmission::new(
        connections.route_revision("measured").unwrap(),
        receipt.as_ref().clone(),
        request.budget.clone(),
        || true,
    )
    .unwrap();
    assert!(connections.bound_profile("measured", &request, &profile).is_ok());

    harden_tls_on_next_snapshot(&ws);
    let result = connections.bound_profile("measured", &request, &profile);
    assert_eq!(ws.store.get("measured").unwrap().options["encrypt"], "strict");
    let Err(error) = result else { panic!("bound an old measured receipt after the saved TLS policy changed") };
    assert_eq!(error.code, ErrorCode::QueryFailed);
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
}

#[tokio::test]
async fn qualification_restore_skips_a_receipt_when_tls_hardens_after_the_route_read() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::new(QualificationFixtureCase::Approve);
    let ws = std::rc::Rc::new(workspace(root.path(), &fixture, true));
    with_explicit_optional_tls(&ws);
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), Default::default()).unwrap();
    install(&ws, &mut outbox, &fixture).await;
    ws.qualification_bindings.replace(vec![]).unwrap();
    harden_tls_on_next_snapshot(&ws);

    let restored = ws
        .read_qualification_bindings(&outbox.delivery(), Default::default(), &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(ws.store.get("measured").unwrap().options["encrypt"], "strict");
    assert_eq!(restored.len(), 0, "restored a receipt for the superseded TLS policy");
    assert!(!measured(&ws, "measured"));
    assert_eq!(fixture.opens(), 1);
}
