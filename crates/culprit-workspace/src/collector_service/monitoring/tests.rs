use super::*;
use crate::{ProviderConstructionPolicy, ProviderRegistration};
use culprit_collector_host::analytical::test_support::{QualificationFixture, QualificationFixtureCase};
use culprit_core::AuthKind;
use culprit_core::engine_ids;
use culprit_core::telemetry::MssqlDataset;
use std::sync::atomic::{AtomicUsize, Ordering};

fn registration(
    fixture: &QualificationFixture,
    factories: Arc<AtomicUsize>,
    profile_intake: bool,
) -> ProviderRegistration {
    let mut registration = ProviderRegistration::new(
        engine_ids::MSSQL,
        Arc::new(move |_, _context| {
            factories.fetch_add(1, Ordering::SeqCst);
            panic!("metadata-only enrollment cannot open a provider")
        }),
        ProviderConstructionPolicy::DeferredNativeWork,
        vec![fixture.recipe.clone()],
    )
    .unwrap();
    if profile_intake {
        registration = registration
            .with_profile_source(
                vec![fixture.recipe.selector.clone()],
                Arc::new(|provider, request, _| provider.telemetry()?.telemetry_source(request)),
            )
            .unwrap();
    }
    registration
}

fn setup(
    root: &Path,
    fixture: &QualificationFixture,
    profile_intake: bool,
) -> (CollectorConfig, CollectorRuntime, Workspace, Arc<AtomicUsize>) {
    let mut config = super::super::tests::config(root);
    config.inventory.targets[0].schedules.clear();
    config.source_credentials.clear();
    config.monitoring = MonitoringPolicy::Standard { budget: fixture.request().budget };
    let factories = Arc::new(AtomicUsize::new(0));
    let runtime = CollectorRuntime::empty(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine_ids::MSSQL, registration(fixture, factories.clone(), profile_intake))
        .unwrap();
    let workspace = runtime.workspace(&config.workspace);
    let mut stored = workspace.store.get("fixture").unwrap();
    stored.auth = AuthKind::NONE;
    workspace.store.put("fixture", stored).unwrap();
    config.validate().unwrap();
    (config, runtime, workspace, factories)
}

#[tokio::test]
async fn enrollment_summary_contains_only_its_curated_logical_fields_and_explicit_mode_keeps_the_existing_inventory() {
    let root = tempfile::tempdir().unwrap();
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let (mut config, _, workspace, _) = setup(root.path(), &fixture, true);
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    let value = serde_json::to_value(&plan.summary).unwrap();
    let keys = value.as_object().unwrap().keys().map(String::as_str).collect::<BTreeSet<_>>();
    assert_eq!(keys, BTreeSet::from(["assigned_targets", "explicit_schedules", "automatic", "gaps", "omitted_gaps"]));
    for gap in value["gaps"].as_array().unwrap() {
        assert_eq!(
            gap.as_object().unwrap().keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(["target", "recipe_id", "reason"])
        );
    }
    config.monitoring = MonitoringPolicy::Explicit;
    assert!(config.validate().is_err());
    config.inventory.targets[0].schedules.push(FleetSchedule {
        id: "manual".into(),
        every_seconds: 300,
        jitter_seconds: 0,
        collection: ScheduledCollection::Snapshot { dataset: SnapshotDataset::Mssql(MssqlDataset::QueryCompilation) },
        budget: fixture.request().budget,
    });
    let explicit = Enrollment::resolve(&workspace, &config).unwrap();
    assert!(explicit.summary.gaps.is_empty());
    assert!(explicit.summary.automatic.is_empty());
    assert_eq!(
        serde_json::to_value(explicit.inventory.unwrap()).unwrap(),
        serde_json::to_value(&config.inventory).unwrap()
    );
}

#[test]
fn standard_native_intake_cannot_be_declared_for_an_eager_or_unverified_factory_or_an_unregistered_selector() {
    let fixture = QualificationFixture::baseline(QualificationFixtureCase::Approve);
    let unverified = ProviderRegistration::new(
        engine_ids::MSSQL,
        Arc::new(|_, _| panic!("metadata validation must not invoke factory")),
        ProviderConstructionPolicy::Unverified,
        vec![fixture.recipe.clone()],
    )
    .unwrap();
    assert!(
        unverified
            .with_profile_source(
                vec![fixture.recipe.selector.clone()],
                Arc::new(|provider, request, _| provider.telemetry()?.telemetry_source(request))
            )
            .is_err()
    );
    let factories = Arc::new(AtomicUsize::new(0));
    let declared = registration(&fixture, factories.clone(), false);
    assert!(
        declared
            .with_profile_source(
                vec![RecipeSelector::Collection(TelemetryCollection::Activity)],
                Arc::new(|provider, request, _| provider.telemetry()?.telemetry_source(request))
            )
            .is_err()
    );
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "postgres")]
fn builtin_pg_workspace(root: &Path) -> (CollectorConfig, Workspace, Arc<AtomicUsize>) {
    let mut config = super::super::tests::config(root);
    config.inventory.targets[0].schedules.clear();
    config.source_credentials.clear();
    config.monitoring = MonitoringPolicy::Standard { budget: CollectionBudget::default() };
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let registration = ProviderRegistration::new(
        engine_ids::POSTGRES,
        Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::SeqCst);
            panic!("metadata-only enrollment cannot open a provider")
        }),
        ProviderConstructionPolicy::DeferredNativeWork,
        crate::registry::postgres::recipes::declarations(),
    )
    .unwrap()
    .with_builtin_safety(
        culprit_postgres_provider::component_version(),
        Arc::new(crate::registry::postgres::verify_builtin_safety),
    )
    .unwrap()
    .with_profile_source(
        vec![RecipeSelector::Collection(TelemetryCollection::Activity)],
        Arc::new(|provider, request, profile| provider.telemetry()?.telemetry_source_for_profile(request, profile)),
    )
    .unwrap();
    let runtime = CollectorRuntime::empty(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine_ids::POSTGRES, registration)
        .unwrap();
    let workspace = runtime.workspace(&config.workspace);
    let mut stored = workspace.store.get("fixture").unwrap();
    stored.engine = engine_ids::POSTGRES;
    stored.auth = AuthKind::NONE;
    workspace.store.put("fixture", stored).unwrap();
    (config, workspace, calls)
}

#[cfg(feature = "postgres")]
#[test]
fn standard_builtin_pg_enrollment_needs_no_operator_receipt_and_never_constructs_a_provider() {
    let root = tempfile::tempdir().unwrap();
    let (config, workspace, calls) = builtin_pg_workspace(root.path());
    let original = Enrollment::resolve(&workspace, &config).unwrap();
    for explicit_standard in [false, true] {
        let mut compact = serde_json::to_value(&config).unwrap();
        if explicit_standard {
            compact["monitoring"] = serde_json::json!({"kind":"standard"});
        } else {
            compact.as_object_mut().unwrap().remove("monitoring");
        }
        compact["inventory"]["targets"][0].as_object_mut().unwrap().remove("schedules");
        let path = root.path().join("collector-compact.json");
        std::fs::write(&path, serde_json::to_vec(&compact).unwrap()).unwrap();
        let parsed = CollectorConfig::from_file(&path).unwrap();
        let plan = Enrollment::resolve(&workspace, &parsed).unwrap();
        assert_eq!(serde_json::to_value(&plan.inventory).unwrap(), serde_json::to_value(&original.inventory).unwrap());
        assert_eq!(serde_json::to_value(&plan.summary).unwrap(), serde_json::to_value(&original.summary).unwrap());
        assert!(!parsed.state.exists());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(plan.summary.automatic.len(), 1);
        assert_eq!(plan.summary.automatic[0].recipe_id, "postgres.activity");
        assert!(plan.summary.gaps.iter().all(|gap| gap.recipe_id.as_deref() != Some("postgres.activity")));
        assert!(
            plan.profiles
                .values()
                .all(|profile| profile.qualification().is_none() && profile.builtin_policy().is_some())
        );
    }
}

#[cfg(feature = "postgres")]
#[test]
fn automatic_activity_preserves_its_six_queries_and_the_exact_distinct_followup_caller_ceiling() {
    for queries in [64, 25, 7, 2] {
        let root = tempfile::tempdir().unwrap();
        let (mut config, workspace, calls) = builtin_pg_workspace(root.path());
        let caller = CollectionBudget {
            max_queries: queries,
            page_rows: 100,
            max_snapshot_rows: 100,
            statement_timeout_ms: 900,
            total_timeout_ms: 4_000,
            ..CollectionBudget::default()
        };
        let mut compact = serde_json::to_value(&config).unwrap();
        compact["monitoring"] = serde_json::json!({"kind":"standard","budget":caller});
        compact["inventory"]["targets"][0].as_object_mut().unwrap().remove("schedules");
        config = serde_json::from_value(compact).unwrap();
        let plan = Enrollment::resolve(&workspace, &config).unwrap();
        let inventory = plan.inventory.as_ref().unwrap();
        let target = &inventory.targets[0];
        let baseline = &target.schedules[0];
        assert_eq!(baseline.budget.max_queries, queries.min(6));
        assert_eq!(baseline.budget.statement_timeout_ms, 900);
        assert_eq!(baseline.budget.total_timeout_ms, 4_000);
        let backend = plan.backend(&workspace);
        let retained = backend
            .investigation_budget("fixture", &CollectionSubject::Database, TelemetryCollection::Activity)
            .unwrap()
            .unwrap();
        assert_eq!(retained, caller, "capture the caller choice once, including all independent dimensions");
        let blocking = workspace
            .telemetry_recipes("fixture")
            .unwrap()
            .into_iter()
            .find(|recipe| recipe.selector == RecipeSelector::Focused(FocusedRecipeKind::Blocking))
            .unwrap();
        assert_eq!(blocking.budget.max_queries, 25);
        assert_eq!(blocking.budget.intersection(&retained).max_queries, queries.min(25));
        assert_eq!(blocking.budget.intersection(&retained).statement_timeout_ms, 900);
        assert!(
            backend
                .investigation_budget("foreign", &CollectionSubject::Database, TelemetryCollection::Activity)
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .investigation_budget(
                    "fixture",
                    &CollectionSubject::Database,
                    TelemetryCollection::Snapshot(SnapshotDataset::Operational)
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        config.monitoring = MonitoringPolicy::Explicit;
        config.inventory.targets[0].schedules = target.schedules.clone();
        let explicit = Enrollment::resolve(&workspace, &config).unwrap();
        assert!(
            explicit
                .backend(&workspace)
                .investigation_budget("fixture", &CollectionSubject::Database, TelemetryCollection::Activity)
                .unwrap()
                .is_none(),
            "an explicit schedule keeps its own existing caller limits"
        );
    }
}

#[cfg(feature = "mssql")]
#[test]
fn standard_builtin_mssql_enrollment_needs_no_operator_receipt_and_never_constructs_a_provider() {
    let root = tempfile::tempdir().unwrap();
    let mut config = super::super::tests::config(root.path());
    config.inventory.targets[0].schedules.clear();
    config.source_credentials.clear();
    config.monitoring = MonitoringPolicy::Standard { budget: CollectionBudget::default() };
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let registration = ProviderRegistration::new(
        engine_ids::MSSQL,
        Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::SeqCst);
            panic!("metadata-only enrollment cannot open a provider")
        }),
        ProviderConstructionPolicy::DeferredNativeWork,
        crate::registry::registration(culprit_core::engine_ids::MSSQL).unwrap().telemetry_recipes().to_vec(),
    )
    .unwrap()
    .with_builtin_safety(
        culprit_mssql_provider::component_version(),
        Arc::new(crate::registry::mssql::builtin_safety::verify),
    )
    .unwrap()
    .with_profile_source(
        crate::registry::mssql::recipes::profile_selectors(),
        Arc::new(|provider, request, profile| provider.telemetry()?.telemetry_source_for_profile(request, profile)),
    )
    .unwrap();
    let runtime = CollectorRuntime::empty(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine_ids::MSSQL, registration)
        .unwrap();
    let workspace = runtime.workspace(&config.workspace);
    let mut stored = workspace.store.get("fixture").unwrap();
    stored.engine = engine_ids::MSSQL;
    stored.auth = AuthKind::NONE;
    workspace.store.put("fixture", stored).unwrap();

    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut enrolled: Vec<&str> = plan.summary.automatic.iter().map(|entry| entry.recipe_id.as_str()).collect();
    enrolled.sort_unstable();
    assert_eq!(
        enrolled,
        [
            "mssql.activity",
            "mssql.cleanup",
            "mssql.deadlock-history",
            "mssql.operational",
            "mssql.settings",
            "mssql.wait-counters",
        ]
    );
    assert!(
        plan.profiles.values().all(|profile| profile.qualification().is_none() && profile.builtin_policy().is_some())
    );
    let backend = plan.backend(&workspace);
    assert!(
        backend
            .investigation_budget("fixture", &CollectionSubject::Database, TelemetryCollection::Activity)
            .unwrap()
            .is_some()
    );

    let mut shared_target = config.inventory.targets[0].clone();
    shared_target.id = "fixture-instance".into();
    shared_target.subject = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("sql-host").qualified("kind", "sql-server-network-machine"),
            native: NativeIdentity::new("sql-host\\PROD").qualified("kind", "sql-server-instance"),
        },
    };
    config.inventory.targets.push(shared_target);
    let with_instance = Enrollment::resolve(&workspace, &config).unwrap();
    let mut instance_enrolled: Vec<&str> = with_instance
        .summary
        .automatic
        .iter()
        .filter(|entry| entry.target == "fixture-instance")
        .map(|entry| entry.recipe_id.as_str())
        .collect();
    instance_enrolled.sort_unstable();
    assert_eq!(
        instance_enrolled,
        [
            "mssql.instance-wait-counters",
            "mssql.memory-failures",
            "mssql.shared-operational",
            "mssql.system-health-deadlocks",
        ]
    );
}

#[cfg(feature = "postgres")]
#[test]
fn standard_builtin_pg_profile_selectors_enroll_activity_settings_and_text_disabled_statement_counters() {
    let root = tempfile::tempdir().unwrap();
    let mut config = super::super::tests::config(root.path());
    config.inventory.targets[0].schedules.clear();
    config.source_credentials.clear();
    config.monitoring = MonitoringPolicy::Standard { budget: CollectionBudget::default() };
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let registration = ProviderRegistration::new(
        engine_ids::POSTGRES,
        Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::SeqCst);
            panic!("metadata-only enrollment cannot open a provider")
        }),
        ProviderConstructionPolicy::DeferredNativeWork,
        crate::registry::postgres::recipes::declarations(),
    )
    .unwrap()
    .with_builtin_safety(
        culprit_postgres_provider::component_version(),
        Arc::new(crate::registry::postgres::verify_builtin_safety),
    )
    .unwrap()
    .with_profile_source(
        crate::registry::postgres::recipes::profile_selectors(),
        Arc::new(|provider, request, profile| provider.telemetry()?.telemetry_source_for_profile(request, profile)),
    )
    .unwrap();
    let runtime = CollectorRuntime::empty(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine_ids::POSTGRES, registration)
        .unwrap();
    let workspace = runtime.workspace(&config.workspace);
    let mut stored = workspace.store.get("fixture").unwrap();
    stored.engine = engine_ids::POSTGRES;
    stored.auth = AuthKind::NONE;
    workspace.store.put("fixture", stored).unwrap();

    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut enrolled: Vec<&str> = plan.summary.automatic.iter().map(|entry| entry.recipe_id.as_str()).collect();
    enrolled.sort_unstable();
    assert_eq!(enrolled, ["postgres.activity", "postgres.settings", "postgres.statement-counters"]);
    assert!(
        plan.profiles.values().all(|profile| profile.qualification().is_none() && profile.builtin_policy().is_some())
    );
}
