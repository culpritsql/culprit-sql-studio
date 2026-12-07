use super::*;
use culprit_core::evidence::test_support::InvestigationFixture;
use culprit_core::evidence::test_support::investigation_fixture;

/// This is a fixture-specific native-work policy, not production qualification or common counter-name inference.
fn native_verifier(calls: Arc<AtomicUsize>) -> RecipeCostVerifier {
    Arc::new(move |receipt, source, record| {
        calls.fetch_add(1, Ordering::SeqCst);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body: culprit_core::ObservationBody::CounterSet(point),
            ..
        }) = &record.record
        else {
            return Ok(false);
        };
        Ok(source.source == "fixture-native-cost"
            && point.identity.id == "owned-native-observer"
            && point.counters.iter().any(|counter| {
                counter.native_object == "native-observer"
                    && counter.native_name == "logical_reads"
                    && counter.unit == CounterUnit::Count
                    && matches!(&counter.value, MeasurementValue::Integer(value) if value == "12")
            })
            && receipt.read_metrics.templates.iter().any(|metric| {
                metric.template_id == digest(b"investigation-fixture-native-query") && metric.completed_tasks == 2
            }))
    })
}

fn selected(
    fixture: &InvestigationFixture,
    factories: Arc<AtomicUsize>,
    verifiers: Arc<AtomicUsize>,
) -> ProviderRegistration {
    registration(fixture.intent.focus.target().engine(), factories, vec![fixture.recipe.clone()])
        .unwrap()
        .with_qualification_authority(fixture.intent.qualification.component().clone(), native_verifier(verifiers))
        .unwrap()
}

#[test]
fn a_measured_catalog_without_its_selected_authority_cannot_approve_any_native_work() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let registration =
        registration(fixture.intent.focus.target().engine(), factories.clone(), vec![fixture.recipe]).unwrap();
    assert!(registration.qualification_component().is_none());
    assert!(
        !registration
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn exact_selected_native_cost_facts_reach_the_pure_verifier_without_opening_a_provider() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let verifiers = Arc::new(AtomicUsize::new(0));
    let registration = selected(&fixture, factories.clone(), verifiers.clone());
    assert_eq!(registration.qualification_component(), Some(fixture.intent.qualification.component()));
    assert!(
        registration
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    assert_eq!(verifiers.load(Ordering::SeqCst), 1);
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn receipt_identity_component_budget_hash_and_ordinal_mismatches_never_reach_a_verifier() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let verifiers = Arc::new(AtomicUsize::new(0));
    let registration = selected(&fixture, factories.clone(), verifiers.clone());
    for changed in ["recipe", "version", "selector", "component", "revision", "budget", "hash", "ordinal", "accounting"]
    {
        let mut receipt = fixture.intent.qualification.measured().unwrap().clone();
        match changed {
            "recipe" => receipt.recipe_id = "another-source.page-wait".into(),
            "version" => receipt.recipe_version += 1,
            "selector" => {
                receipt.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                    culprit_core::telemetry::MssqlFocusedRecipeKind::RequestMemory,
                ))
            }
            "component" => receipt.component.component = "another-native-reader".into(),
            "revision" => receipt.component.revision = Some("different-native-reader-build".into()),
            "budget" => receipt.tested_budget.max_queries += 1,
            "hash" => receipt.evidence.payload_sha256 = digest(b"different-native-artifact"),
            "ordinal" => receipt.evidence.row_ordinal += 1,
            _ => receipt.read_metrics.templates[0].client_elapsed_ms = 2.0,
        }
        assert!(receipt.is_valid(), "{changed}: syntax alone is not authority");
        assert!(!registration.verify_cost(&receipt, &fixture.source, &fixture.record).unwrap(), "{changed}");
    }
    assert_eq!(verifiers.load(Ordering::SeqCst), 0);
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn changed_artifact_source_target_native_payload_capture_or_export_format_is_rejected_before_callback() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let verifiers = Arc::new(AtomicUsize::new(0));
    let registration = selected(&fixture, factories.clone(), verifiers.clone());
    for changed in ["source", "target", "payload", "capture", "format"] {
        let mut source = fixture.source.clone();
        let mut record = fixture.record.clone();
        match changed {
            "source" => source.source = "another-native-observer".into(),
            "target" => {
                source.target = culprit_core::DatabaseIdentity::server(
                    fixture.source.target.engine(),
                    "db",
                    "another-native-host.invalid",
                    1433,
                    None,
                )
                .into();
            }
            "payload" => {
                let TelemetryRecord::Operational(culprit_core::Observation {
                    body: culprit_core::ObservationBody::CounterSet(point),
                    ..
                }) = &mut record.record
                else {
                    panic!()
                };
                point.counters[0].value = MeasurementValue::Integer("1".into());
            }
            "capture" => record.capture.revision.as_mut().unwrap().sequence = "2".into(),
            _ => record.format_version += 1,
        }
        assert!(
            !registration.verify_cost(fixture.intent.qualification.measured().unwrap(), &source, &record).unwrap(),
            "{changed}"
        );
    }
    assert_eq!(verifiers.load(Ordering::SeqCst), 0);
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn absent_unqualified_or_different_current_catalogs_do_not_inherit_a_receipts_authority() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let verifiers = Arc::new(AtomicUsize::new(0));
    let mut unqualified = fixture.recipe.clone();
    unqualified.admission = RecipeAdmission::Unqualified;
    let mut another = fixture.recipe.clone();
    another.id = "another-source.page-wait-focus".into();
    let RecipeAdmission::Measured(receipt) = &mut another.admission else { panic!() };
    receipt.recipe_id = another.id.clone();
    for recipes in [vec![], vec![unqualified], vec![another]] {
        let registration = registration(fixture.intent.focus.target().engine(), factories.clone(), recipes)
            .unwrap()
            .with_qualification_authority(
                fixture.intent.qualification.component().clone(),
                native_verifier(verifiers.clone()),
            )
            .unwrap();
        assert!(
            !registration
                .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
                .unwrap()
        );
    }
    assert_eq!(verifiers.load(Ordering::SeqCst), 0);
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn a_registered_pure_verifier_can_reject_or_fail_without_native_construction() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let verifiers = Arc::new(AtomicUsize::new(0));
    for fail in [false, true] {
        let calls = verifiers.clone();
        let registration =
            registration(fixture.intent.focus.target().engine(), factories.clone(), vec![fixture.recipe.clone()])
                .unwrap()
                .with_qualification_authority(
                    fixture.intent.qualification.component().clone(),
                    Arc::new(move |_, _, _| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if fail {
                            Err(Error::new(ErrorCode::QueryFailed, "native-cost proof cannot be verified"))
                        } else {
                            Ok(false)
                        }
                    }),
                )
                .unwrap();
        let result = registration.verify_cost(
            fixture.intent.qualification.measured().unwrap(),
            &fixture.source,
            &fixture.record,
        );
        if fail {
            assert_eq!(result.unwrap_err().code, ErrorCode::QueryFailed);
        } else {
            assert!(!result.unwrap());
        }
    }
    assert_eq!(verifiers.load(Ordering::SeqCst), 2);
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn valid_client_accounting_and_a_matching_reference_cannot_replace_native_cost_measurements() {
    let mut fixture = investigation_fixture();
    let TelemetryRecord::Operational(culprit_core::Observation {
        body: culprit_core::ObservationBody::CounterSet(point),
        ..
    }) = &mut fixture.record.record
    else {
        panic!()
    };
    point.counters.clear();
    point.properties.insert("client_elapsed_ms".into(), "1.25".into());
    assert!(fixture.record.record.is_valid());
    let reference = DiagnosticEvidenceRef::from_export(
        &fixture.source,
        &fixture.intent.qualification.measured().unwrap().evidence.manifest_sha256,
        &fixture.record,
        fixture.intent.qualification.measured().unwrap().evidence.row_ordinal,
    )
    .unwrap();
    fixture.intent.qualification.measured_mut().unwrap().evidence = reference;
    let RecipeAdmission::Measured(receipt) = &mut fixture.recipe.admission else { panic!() };
    **receipt = fixture.intent.qualification.measured().unwrap().clone();
    assert!(fixture.recipe.is_valid());
    let factories = Arc::new(AtomicUsize::new(0));
    let verifiers = Arc::new(AtomicUsize::new(0));
    let registration = selected(&fixture, factories.clone(), verifiers.clone());
    assert!(
        !registration
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    assert_eq!(verifiers.load(Ordering::SeqCst), 1, "only the source can interpret its measured native cost facts");
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn unknown_components_and_mismatched_selected_authorities_cannot_approve_a_receipt() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let verifiers = Arc::new(AtomicUsize::new(0));
    for missing in ["component", "version", "revision", "empty-revision"] {
        let mut component = fixture.intent.qualification.component().clone();
        match missing {
            "component" => component.component.clear(),
            "version" => component.version = None,
            "revision" => component.revision = None,
            _ => component.revision = Some(String::new()),
        }
        let error =
            registration(fixture.intent.focus.target().engine(), factories.clone(), vec![fixture.recipe.clone()])
                .unwrap()
                .with_qualification_authority(component, native_verifier(verifiers.clone()))
                .err()
                .unwrap();
        assert_eq!(error.code, ErrorCode::InvalidInput);
    }
    let mut different = fixture.intent.qualification.component().clone();
    different.revision = Some("another-selected-native-implementation".into());
    let registration =
        registration(fixture.intent.focus.target().engine(), factories.clone(), vec![fixture.recipe.clone()])
            .unwrap()
            .with_qualification_authority(different, native_verifier(verifiers.clone()))
            .unwrap();
    assert!(
        !registration
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    assert_eq!(verifiers.load(Ordering::SeqCst), 0);
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn unqualified_sibling_engine_does_not_borrow_another_engines_cost_verifier() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let verifiers = Arc::new(AtomicUsize::new(0));
    let directory = tempfile::tempdir().unwrap();
    let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
    let engine_a = fixture.intent.focus.target().engine();
    let engine_b = roster
        .engines()
        .map(|engine| engine.id())
        .find(|id| *id != engine_a)
        .expect("built-in roster must contain a sibling engine");

    let duplicate = Workspace::open_in(directory.path(), roster.clone())
        .with_provider(engine_a.clone(), selected(&fixture, factories.clone(), verifiers.clone()))
        .unwrap()
        .with_provider(
            engine_a.clone(),
            registration(engine_a.clone(), factories.clone(), vec![fixture.recipe.clone()]).unwrap(),
        )
        .err()
        .expect("second provider registration for the same engine must be refused");
    assert_eq!(duplicate.code, ErrorCode::InvalidInput);

    // Register engine A with a cost verifier and engine B without one on the same workspace;
    // engine B must never borrow engine A's cost verifier.
    let workspace = Workspace::open_in(directory.path(), roster)
        .with_provider(engine_a.clone(), selected(&fixture, factories.clone(), verifiers.clone()))
        .unwrap()
        .with_provider(
            engine_b.clone(),
            registration(engine_b.clone(), factories.clone(), vec![fixture.recipe.clone()]).unwrap(),
        )
        .unwrap();
    let sibling = &workspace.providers.iter().find(|(selected, _)| *selected == engine_b).unwrap().1;
    assert!(sibling.qualification_component().is_none());
    assert!(
        !sibling
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    assert_eq!(verifiers.load(Ordering::SeqCst), 0);
    assert_eq!(factories.load(Ordering::SeqCst), 0);

    let qualified = &workspace.providers.iter().find(|(selected, _)| *selected == engine_a).unwrap().1;
    assert_eq!(qualified.qualification_component(), Some(fixture.intent.qualification.component()));
    assert!(
        qualified
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    assert_eq!(verifiers.load(Ordering::SeqCst), 1);
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn provider_registration_authority_and_intake_builders_are_set_once() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let verifiers = Arc::new(AtomicUsize::new(0));
    let engine = fixture.intent.focus.target().engine();
    let component = fixture.intent.qualification.component().clone();

    let second_qual = registration(engine.clone(), factories.clone(), vec![fixture.recipe.clone()])
        .unwrap()
        .with_qualification_authority(component.clone(), native_verifier(verifiers.clone()))
        .unwrap()
        .with_qualification_authority(component.clone(), native_verifier(verifiers.clone()))
        .err()
        .expect("second with_qualification_authority call must be refused");
    assert_eq!(second_qual.code, ErrorCode::InvalidInput);

    let second_safety = registration(engine.clone(), factories.clone(), vec![fixture.recipe.clone()])
        .unwrap()
        .with_builtin_safety(component.clone(), Arc::new(|_| Ok(true)))
        .unwrap()
        .with_builtin_safety(component, Arc::new(|_| Ok(true)))
        .err()
        .expect("second with_builtin_safety call must be refused");
    assert_eq!(second_safety.code, ErrorCode::InvalidInput);

    #[cfg(feature = "collector")]
    {
        let mut baseline_recipe = fixture.recipe.clone();
        baseline_recipe.purpose = culprit_core::telemetry::RecipePurpose::Baseline;
        let selector = baseline_recipe.selector.clone();
        let second_profile_source = registration(engine.clone(), factories.clone(), vec![baseline_recipe])
            .unwrap()
            .with_profile_source(vec![selector.clone()], Arc::new(|_, _, _| panic!("not invoked")))
            .unwrap()
            .with_profile_source(vec![selector], Arc::new(|_, _, _| panic!("not invoked")))
            .err()
            .expect("second with_profile_source call must be refused");
        assert_eq!(second_profile_source.code, ErrorCode::InvalidInput);

        let second_issuer = registration(engine, factories, vec![fixture.recipe.clone()])
            .unwrap()
            .with_native_qualification_issuer(
                Arc::new(|_, _| panic!("not invoked")),
                Arc::new(|_| panic!("not invoked")),
            )
            .unwrap()
            .with_native_qualification_issuer(
                Arc::new(|_, _| panic!("not invoked")),
                Arc::new(|_| panic!("not invoked")),
            )
            .err()
            .expect("second with_native_qualification_issuer call must be refused");
        assert_eq!(second_issuer.code, ErrorCode::InvalidInput);
    }
}
