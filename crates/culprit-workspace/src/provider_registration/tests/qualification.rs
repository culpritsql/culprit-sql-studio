use super::*;
use crate::capture_fixtures::investigations::InvestigationFixture;
use crate::capture_fixtures::investigations::investigation_fixture;
use culprit_model::{
    ComponentVersion,
    error::{ErrorCode, Result},
    plan::digest,
    runtime_measurement::MeasurementValue,
};
use culprit_protocol::DiagnosticEvidenceRef;

fn attach_native_issuer(registration: ProviderRegistration) -> ProviderRegistration {
    #[cfg(feature = "collector")]
    {
        use culprit_model::error::Error;
        registration
            .with_native_qualification_issuer(
                Arc::new(|_, _| Err(Error::internal("structural verification must not open a qualification source"))),
                Arc::new(|_| Err(Error::internal("structural verification must not invoke live issuance"))),
            )
            .unwrap()
    }
    #[cfg(not(feature = "collector"))]
    {
        registration
    }
}

fn selected_with_component(
    fixture: &InvestigationFixture,
    component: ComponentVersion,
    factories: Arc<AtomicUsize>,
    recipes: Vec<RecipeDescriptor>,
) -> Result<ProviderRegistration> {
    let registration = registration(fixture.intent.focus.target().engine(), factories, recipes)?
        .with_builtin_safety(component, Arc::new(|_| Ok(false)))?;
    Ok(attach_native_issuer(registration))
}

fn selected(fixture: &InvestigationFixture, factories: Arc<AtomicUsize>) -> ProviderRegistration {
    selected_with_component(
        fixture,
        fixture.intent.qualification.component().clone(),
        factories,
        vec![fixture.recipe.clone()],
    )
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
fn native_issuer_and_qualification_component_verify_structural_measured_receipt_without_opening_provider() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let selected = selected(&fixture, factories.clone());
    assert_eq!(selected.qualification_component(), Some(fixture.intent.qualification.component()));
    #[cfg(feature = "collector")]
    assert!(
        selected
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    #[cfg(feature = "collector")]
    {
        let without_issuer =
            registration(fixture.intent.focus.target().engine(), factories.clone(), vec![fixture.recipe.clone()])
                .unwrap()
                .with_builtin_safety(fixture.intent.qualification.component().clone(), Arc::new(|_| Ok(false)))
                .unwrap();
        assert!(
            !without_issuer
                .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
                .unwrap()
        );
    }
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn receipt_identity_component_budget_hash_and_ordinal_mismatches_never_reach_a_verifier() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let registration = selected(&fixture, factories.clone());
    #[cfg(feature = "collector")]
    assert!(
        registration
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    for changed in ["recipe", "version", "selector", "component", "revision", "budget", "hash", "ordinal", "accounting"]
    {
        let mut receipt = fixture.intent.qualification.measured().unwrap().clone();
        match changed {
            "recipe" => receipt.recipe_id = "another-source.page-wait".into(),
            "version" => receipt.recipe_version += 1,
            "selector" => {
                receipt.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                    culprit_mssql_portable::capture::MssqlFocusedRecipeKind::RequestMemory,
                ))
            }
            "component" => receipt.component.component = "another-native-reader".into(),
            "revision" => receipt.component.revision = Some("different-native-reader-build".into()),
            "budget" => receipt.tested_budget.max_queries += 1,
            "hash" => receipt.evidence.payload_sha256 = digest(b"different-native-artifact").into(),
            "ordinal" => receipt.evidence.row_ordinal += 1,
            _ => receipt.read_metrics.templates[0].client_elapsed_ms = 2.0,
        }
        assert!(receipt.is_valid(), "{changed}: syntax alone is not authority");
        assert!(!registration.verify_cost(&receipt, &fixture.source, &fixture.record).unwrap(), "{changed}");
    }
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn changed_artifact_source_target_native_payload_capture_or_export_format_is_rejected_before_callback() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let registration = selected(&fixture, factories.clone());
    #[cfg(feature = "collector")]
    assert!(
        registration
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    for changed in ["source", "target", "payload", "capture", "format"] {
        let mut source = fixture.source.clone();
        let mut record = fixture.record.clone();
        match changed {
            "source" => source.source = "another-native-observer".into(),
            "target" => {
                source.target = culprit_model::identity::DatabaseIdentity::server(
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
                point.counters[0].value = MeasurementValue::count(1);
            }
            "capture" => record.capture.revision.as_mut().unwrap().sequence = "2".into(),
            _ => record.format_version += 1,
        }
        assert!(
            !registration.verify_cost(fixture.intent.qualification.measured().unwrap(), &source, &record).unwrap(),
            "{changed}"
        );
    }
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn absent_unqualified_or_different_current_catalogs_do_not_inherit_a_receipts_authority() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let mut unqualified = fixture.recipe.clone();
    unqualified.admission = RecipeAdmission::Unqualified;
    let mut another = fixture.recipe.clone();
    another.id = "another-source.page-wait-focus".into();
    let RecipeAdmission::Measured(receipt) = &mut another.admission else { panic!() };
    receipt.recipe_id = another.id.clone();
    for recipes in [vec![], vec![unqualified], vec![another]] {
        let registration = selected_with_component(
            &fixture,
            fixture.intent.qualification.component().clone(),
            factories.clone(),
            recipes,
        )
        .unwrap();
        assert!(
            !registration
                .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
                .unwrap()
        );
    }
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
    let registration = selected(&fixture, factories.clone());
    assert!(
        !registration
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn unobserved_or_foreign_native_session_work_cannot_replace_native_cost_measurements() {
    use culprit_core::telemetry::NativeSessionReadWork;
    use culprit_mssql::resources::session_read::{
        NativeReadSettlement, NativeReadWorkIssue, qualification::accounting::RecordedSessionWork,
    };

    let build_empty_counter_fixture = |work: NativeSessionReadWork| {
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
        let measured = fixture.intent.qualification.measured_mut().unwrap();
        measured.evidence = reference;
        measured.read_metrics.native_session_work = Some(Box::new(work));
        assert!(measured.is_valid(), "receipt must pass structural validity to test cost qualification gate");
        let RecipeAdmission::Measured(receipt) = &mut fixture.recipe.admission else { panic!() };
        **receipt = measured.clone();
        assert!(fixture.recipe.is_valid());
        fixture
    };

    // 1. Valid Quiescent unobserved/unqualified native_session_work (interval: None, issue: NativeScopeUnqualified)
    //    carries zero measured native cost and must NOT satisfy verify_cost.
    let unobserved = NativeSessionReadWork::from(RecordedSessionWork {
        qualification_work: None,
        settlement: NativeReadSettlement::Quiescent,
        issue: Some(NativeReadWorkIssue::NativeScopeUnqualified),
        interval: None,
    });
    let fixture = build_empty_counter_fixture(unobserved);
    let factories = Arc::new(AtomicUsize::new(0));
    let registration = selected(&fixture, factories.clone());
    assert!(
        !registration
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap(),
        "unobserved NativeScopeUnqualified session work must not satisfy verify_cost"
    );
    assert_eq!(factories.load(Ordering::SeqCst), 0);

    // 2. A valid settled native_session_work measured against a DIFFERENT target must NOT satisfy verify_cost.
    let foreign_work = *crate::capture_fixtures::source_overhead::native_source_overhead_read_metrics()
        .native_session_work
        .expect("fixture has settled native_session_work");
    let foreign_fixture = build_empty_counter_fixture(foreign_work.clone());
    let foreign_reg = selected(&foreign_fixture, factories.clone());
    assert!(
        !foreign_reg
            .verify_cost(
                foreign_fixture.intent.qualification.measured().unwrap(),
                &foreign_fixture.source,
                &foreign_fixture.record
            )
            .unwrap(),
        "foreign-target native_session_work must not satisfy verify_cost"
    );
    assert_eq!(factories.load(Ordering::SeqCst), 0);

    // 3. Positive control (with collector issuer): a valid settled native_session_work bound to fixture.source.target
    //    with comparable counters DOES satisfy verify_cost even when operational point.counters is empty.
    #[cfg(feature = "collector")]
    {
        let mut bound_work = foreign_work;
        let base_fixture = investigation_fixture();
        bound_work.session_work_mut().unwrap().interval.as_mut().unwrap().context.target =
            base_fixture.source.target.clone();
        let bound_fixture = build_empty_counter_fixture(bound_work);
        let bound_reg = selected(&bound_fixture, factories.clone());
        assert!(
            bound_reg
                .verify_cost(
                    bound_fixture.intent.qualification.measured().unwrap(),
                    &bound_fixture.source,
                    &bound_fixture.record
                )
                .unwrap(),
            "settled source-bound native_session_work with comparable counters should satisfy verify_cost"
        );
        assert_eq!(factories.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn stale_window_or_unsettled_qualification_phases_cannot_satisfy_verify_cost() {
    use culprit_core::telemetry::NativeSessionReadWork;
    use culprit_mssql::resources::session_read::{
        NativeReadSettlement, NativeReadWorkIssue,
        qualification::accounting::{MssqlQualificationReadWork, PhaseSessionWork, ReadPhaseAccounting},
    };
    use culprit_protocol::read_metrics::{ReadWorkMetrics, session_work::HoldsSessionWork};
    use culprit_read::{ReadProgress, ReadTaskOutcome};
    use std::time::Duration;

    let build_empty_counter_fixture = |work: NativeSessionReadWork| {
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
        let measured = fixture.intent.qualification.measured_mut().unwrap();
        measured.evidence = reference;
        measured.read_metrics.native_session_work = Some(Box::new(work));
        assert!(measured.is_valid(), "receipt must pass structural validity to test cost qualification gate");
        let RecipeAdmission::Measured(receipt) = &mut fixture.recipe.admission else { panic!() };
        **receipt = measured.clone();
        assert!(fixture.recipe.is_valid());
        fixture
    };

    let base_fixture = investigation_fixture();
    let mut base_work = *crate::capture_fixtures::source_overhead::native_source_overhead_read_metrics()
        .native_session_work
        .expect("fixture has settled native_session_work");
    base_work.session_work_mut().unwrap().interval.as_mut().unwrap().context.target =
        base_fixture.source.target.clone();

    // 1. Disjoint observation window (2019 vs source's 2020 window) must NOT satisfy verify_cost.
    let mut stale_work = base_work.clone();
    let stale_ctx = &mut stale_work.session_work_mut().unwrap().interval.as_mut().unwrap().context;
    stale_ctx.observed_from = "2019-01-01T12:00:00.000000001Z".into();
    stale_ctx.observed_until = "2019-01-01T12:00:01.000000009Z".into();
    let stale_fixture = build_empty_counter_fixture(stale_work);
    let factories = Arc::new(AtomicUsize::new(0));
    let stale_reg = selected(&stale_fixture, factories.clone());
    assert!(
        !stale_reg
            .verify_cost(
                stale_fixture.intent.qualification.measured().unwrap(),
                &stale_fixture.source,
                &stale_fixture.record
            )
            .unwrap(),
        "native_session_work outside source observation window must not satisfy verify_cost"
    );

    // 2. Attached qualification_work whose observer phase carries a SessionChanged issue must NOT satisfy verify_cost.
    let phase_metrics = |queries: u32, native: Option<NativeSessionReadWork>| {
        let recorder = culprit_read::ReadMetricsRecorder::with_grammar(
            culprit_portable_roster::builtin_roster()
                .require(&culprit_portable_roster::engine_ids::MSSQL)
                .unwrap()
                .grammar(),
        );
        for _ in 0..queries {
            let id = recorder.begin("SELECT /* culprit */ 1");
            recorder.finish(id.as_deref(), Duration::ZERO, &ReadProgress::default(), &ReadTaskOutcome::default());
        }
        let mut metrics: ReadWorkMetrics<PhaseSessionWork> = recorder.snapshot().unwrap().into();
        metrics.native_session_work =
            native.map(|work| Box::new(PhaseSessionWork::from(work.session_work().unwrap().clone())));
        metrics
    };
    let mut prep_native = base_work.clone();
    {
        let prep_mssql = prep_native.session_work_mut().unwrap();
        prep_mssql.settlement = NativeReadSettlement::Pending;
        let prep_interval = prep_mssql.interval.as_mut().unwrap();
        prep_interval.initial.query_ordinal = 1;
        prep_interval.latest = None;
        prep_interval.context.observed_from = "2020-01-01T11:59:59Z".into();
        prep_interval.context.observed_until = "2020-01-01T11:59:59Z".into();
    }
    let mut bad_obs_native = base_work.clone();
    {
        let obs_mssql = bad_obs_native.session_work_mut().unwrap();
        obs_mssql.issue = Some(NativeReadWorkIssue::SessionChanged);
        obs_mssql.interval.as_mut().unwrap().session.id = "72".into();
    }
    let mut bad_qual_work = base_work.clone();
    bad_qual_work.session_work_mut().unwrap().qualification_work = Some(Box::new(MssqlQualificationReadWork {
        aggregate_budget: culprit_protocol::CollectionBudget::default(),
        preparation: ReadPhaseAccounting {
            queries: 1,
            metrics: Box::new(phase_metrics(1, Some(prep_native))),
            session_setup: Box::new(phase_metrics(1, None)),
        },
        observer: ReadPhaseAccounting {
            queries: 1,
            metrics: Box::new(phase_metrics(1, Some(bad_obs_native))),
            session_setup: Box::new(phase_metrics(1, None)),
        },
    }));
    let bad_qual_fixture = build_empty_counter_fixture(bad_qual_work);
    let bad_qual_reg = selected(&bad_qual_fixture, factories.clone());
    assert!(
        !bad_qual_reg
            .verify_cost(
                bad_qual_fixture.intent.qualification.measured().unwrap(),
                &bad_qual_fixture.source,
                &bad_qual_fixture.record
            )
            .unwrap(),
        "qualification_work with observer SessionChanged issue must not satisfy verify_cost"
    );

    // 3. Regression guard: attached qualification_work whose preparation phase carries a SessionChanged issue must NOT
    // satisfy verify_cost (`settled(&self.preparation.metrics)` already enforces `work.issue.is_none()`; R46b-L1/R48b-M3).
    let mut bad_prep_native = base_work.clone();
    {
        let prep_mssql = bad_prep_native.session_work_mut().unwrap();
        prep_mssql.issue = Some(NativeReadWorkIssue::SessionChanged);
        prep_mssql.interval.as_mut().unwrap().session.id = "73".into();
    }
    let mut good_obs_native = base_work.clone();
    good_obs_native.session_work_mut().unwrap().interval.as_mut().unwrap().session.id = "74".into();
    let mut bad_prep_qual_work = base_work;
    bad_prep_qual_work.session_work_mut().unwrap().qualification_work = Some(Box::new(MssqlQualificationReadWork {
        aggregate_budget: culprit_protocol::CollectionBudget::default(),
        preparation: ReadPhaseAccounting {
            queries: 1,
            metrics: Box::new(phase_metrics(1, Some(bad_prep_native))),
            session_setup: Box::new(phase_metrics(1, None)),
        },
        observer: ReadPhaseAccounting {
            queries: 1,
            metrics: Box::new(phase_metrics(1, Some(good_obs_native))),
            session_setup: Box::new(phase_metrics(1, None)),
        },
    }));
    let bad_prep_fixture = build_empty_counter_fixture(bad_prep_qual_work);
    let bad_prep_reg = selected(&bad_prep_fixture, factories.clone());
    assert!(
        !bad_prep_reg
            .verify_cost(
                bad_prep_fixture.intent.qualification.measured().unwrap(),
                &bad_prep_fixture.source,
                &bad_prep_fixture.record
            )
            .unwrap(),
        "qualification_work with preparation SessionChanged issue must not satisfy verify_cost"
    );
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[cfg(not(feature = "collector"))]
#[test]
fn verify_cost_and_verify_candidate_fail_closed_without_collector_native_issuer() {
    let fixture = investigation_fixture();
    let receipt = fixture.intent.qualification.measured().unwrap();
    let factories = Arc::new(AtomicUsize::new(0));
    let engine_a = fixture.intent.focus.target().engine();
    let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
    let engine_b = roster
        .engines()
        .map(|engine| engine.id())
        .find(|id| *id != engine_a)
        .expect("built-in roster must contain a sibling engine");

    // 1. Direct selected registration with builtin safety component (matches line 63 baseline).
    let direct = selected(&fixture, factories.clone());
    assert_eq!(direct.qualification_component(), Some(fixture.intent.qualification.component()));
    assert!(!direct.verify_cost(receipt, &fixture.source, &fixture.record).unwrap());
    assert!(!direct.verify_candidate(receipt, &fixture.source, &fixture.record).unwrap());

    // 2. Selected registration used for receipt-mismatch checks (matches line 89 baseline).
    let for_receipt_checks = selected(&fixture, factories.clone());
    assert!(!for_receipt_checks.verify_cost(receipt, &fixture.source, &fixture.record).unwrap());
    assert!(!for_receipt_checks.verify_candidate(receipt, &fixture.source, &fixture.record).unwrap());

    // 3. Selected registration used for artifact-mutation checks (matches line 123 baseline).
    let for_artifact_checks = selected(&fixture, factories.clone());
    assert!(!for_artifact_checks.verify_cost(receipt, &fixture.source, &fixture.record).unwrap());
    assert!(!for_artifact_checks.verify_candidate(receipt, &fixture.source, &fixture.record).unwrap());

    // 4. Workspace-registered engine alongside an unqualified sibling (matches line 274 baseline).
    let directory = tempfile::tempdir().unwrap();
    let workspace = Workspace::open_in(directory.path(), roster)
        .with_provider(engine_a.clone(), selected(&fixture, factories.clone()))
        .unwrap()
        .with_provider(
            engine_b.clone(),
            registration(engine_b.clone(), factories.clone(), vec![fixture.recipe.clone()]).unwrap(),
        )
        .unwrap();
    let qualified = &workspace.providers.iter().find(|(id, _)| *id == engine_a).unwrap().1;
    assert_eq!(qualified.qualification_component(), Some(fixture.intent.qualification.component()));
    assert!(!qualified.verify_cost(receipt, &fixture.source, &fixture.record).unwrap());
    assert!(!qualified.verify_candidate(receipt, &fixture.source, &fixture.record).unwrap());
    let sibling = &workspace.providers.iter().find(|(id, _)| *id == engine_b).unwrap().1;
    assert!(!sibling.verify_cost(receipt, &fixture.source, &fixture.record).unwrap());
    assert!(!sibling.verify_candidate(receipt, &fixture.source, &fixture.record).unwrap());

    // Built-in safety verifier returning true still never grants cost verification without a native issuer.
    let allowing_safety = registration(engine_a, factories.clone(), vec![fixture.recipe.clone()])
        .unwrap()
        .with_builtin_safety(fixture.intent.qualification.component().clone(), Arc::new(|_| Ok(true)))
        .unwrap();
    assert!(!allowing_safety.verify_cost(receipt, &fixture.source, &fixture.record).unwrap());
    assert!(!allowing_safety.verify_candidate(receipt, &fixture.source, &fixture.record).unwrap());
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn unknown_components_and_mismatched_selected_authorities_cannot_approve_a_receipt() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    for missing in ["component", "version", "empty-revision"] {
        let mut component = fixture.intent.qualification.component().clone();
        match missing {
            "component" => component.component.clear(),
            "version" => component.version = None,
            _ => component.revision = Some(String::new()),
        }
        let error = selected_with_component(&fixture, component, factories.clone(), vec![fixture.recipe.clone()])
            .err()
            .unwrap();
        assert_eq!(error.code, ErrorCode::InvalidInput, "{missing}");
    }
    let mut no_revision = fixture.intent.qualification.component().clone();
    no_revision.revision = None;
    let unrevised =
        selected_with_component(&fixture, no_revision, factories.clone(), vec![fixture.recipe.clone()]).unwrap();
    assert!(
        !unrevised
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );

    let mut different = fixture.intent.qualification.component().clone();
    different.revision = Some("another-selected-native-implementation".into());
    let registration =
        selected_with_component(&fixture, different, factories.clone(), vec![fixture.recipe.clone()]).unwrap();
    assert!(
        !registration
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn unqualified_sibling_engine_does_not_borrow_another_engines_cost_verifier() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let directory = tempfile::tempdir().unwrap();
    let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
    let engine_a = fixture.intent.focus.target().engine();
    let engine_b = roster
        .engines()
        .map(|engine| engine.id())
        .find(|id| *id != engine_a)
        .expect("built-in roster must contain a sibling engine");

    let duplicate = Workspace::open_in(directory.path(), roster.clone())
        .with_provider(engine_a.clone(), selected(&fixture, factories.clone()))
        .unwrap()
        .with_provider(
            engine_a.clone(),
            registration(engine_a.clone(), factories.clone(), vec![fixture.recipe.clone()]).unwrap(),
        )
        .err()
        .expect("second provider registration for the same engine must be refused");
    assert_eq!(duplicate.code, ErrorCode::InvalidInput);

    // Register engine A with a qualification authority and engine B without one on the same workspace;
    // engine B must never borrow engine A's qualification authority.
    let workspace = Workspace::open_in(directory.path(), roster)
        .with_provider(engine_a.clone(), selected(&fixture, factories.clone()))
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
    assert_eq!(factories.load(Ordering::SeqCst), 0);

    let qualified = &workspace.providers.iter().find(|(selected, _)| *selected == engine_a).unwrap().1;
    assert_eq!(qualified.qualification_component(), Some(fixture.intent.qualification.component()));
    #[cfg(feature = "collector")]
    assert!(
        qualified
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[test]
fn provider_registration_authority_and_intake_builders_are_set_once() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let engine = fixture.intent.focus.target().engine();
    let component = fixture.intent.qualification.component().clone();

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
        let baseline_recipe = recipe("fixture.baseline");
        let selector = baseline_recipe.selector.clone();
        let second_profile_source = registration(engine.clone(), factories.clone(), vec![baseline_recipe])
            .unwrap()
            .with_profile_selectors(vec![selector.clone()])
            .unwrap()
            .with_profile_selectors(vec![selector])
            .err()
            .expect("second with_profile_selectors call must be refused");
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
