//! Exercise static registration through the same SQL Server binding used for native collection.

use culprit_core::telemetry::NativeDataset;
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
use culprit_protocol::recipes::RecipeSubject;

use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};

use super::{MssqlBinding, MssqlProvider};
use culprit_core::ProviderReads;
use culprit_core::{TelemetryProvider, telemetry::*};
use culprit_model::NativeIdentity;
use culprit_model::identity::{SharedResourceIdentity, SharedResourceKind};
use culprit_portable_roster::engine_ids;
use culprit_protocol::RecipePurpose;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown};

fn fixture_binding() -> MssqlBinding {
    MssqlBinding(
        MssqlProvider::new(&culprit_protocol::connection::ConnectionSpec {
            engine: Some(engine_ids::MSSQL),
            host: "never-connect.fixture.invalid".into(),
            database: Some("fixture".into()),
            user: Some("reader".into()),
            ..Default::default()
        })
        .unwrap(),
    )
}

fn installed_recipe(id: &str) -> RecipeDescriptor {
    crate::registry::registration(engine_ids::MSSQL)
        .unwrap()
        .telemetry_recipes()
        .iter()
        .find(|recipe| recipe.id == id)
        .unwrap()
        .clone()
}

#[test]
fn task_space_has_its_installed_recipe_contract() {
    let recipe = installed_recipe("mssql.task-space");
    assert_eq!(recipe.version, 6);
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
}

#[test]
fn readable_secondary_recovery_has_its_installed_recipe_contract() {
    let recipe = installed_recipe("mssql.readable-secondary-recovery");
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.budget.max_queries, 15);
}

#[test]
fn current_request_work_has_its_installed_recipe_contract() {
    let recipe = installed_recipe("mssql.current-request-work");
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.version, 2);
    assert_eq!(recipe.budget.max_queries, 11);
}

#[test]
fn execution_profile_has_its_installed_recipe_contract() {
    let recipe = installed_recipe("mssql.current-execution-profile");
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.budget.max_queries, 16);
    assert_eq!(recipe.version, 3);
}

#[test]
fn page_holders_has_its_installed_recipe_contract() {
    let recipe = installed_recipe("mssql.focused-page-task-holders");
    assert_eq!(
        recipe.selector,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql::focused_recipe::MssqlFocusedRecipeKind::PageTaskHolders
        ))
    );
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.subjects, [RecipeSubject::Database]);
    assert_eq!(recipe.budget.max_queries, 29, "twenty-eight reader queries and one possible session SET batch");
    assert_eq!(recipe.budget.statement_timeout_ms, 1000);
    assert_eq!(recipe.budget.total_timeout_ms, 5000);
}

#[test]
fn page_writers_has_its_installed_recipe_contract() {
    let recipe = installed_recipe("mssql.focused-page-wait-writers");
    assert_eq!(
        recipe.selector,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql::focused_recipe::MssqlFocusedRecipeKind::PageWaitWriters
        ))
    );
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.subjects, [RecipeSubject::Database]);
}

#[test]
fn page_tasks_has_its_installed_recipe_contract() {
    let recipe = installed_recipe("mssql.page-wait-tasks");
    assert_eq!(
        recipe.selector,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql::focused_recipe::MssqlFocusedRecipeKind::PageWaitTasks
        ))
    );
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.subjects, [RecipeSubject::Database]);
}

#[test]
fn expanded_readable_history_contract_remains_unqualified_without_changing_primary_ids_or_default_admission() {
    let recipe = installed_recipe("mssql.resource-history");
    assert_eq!(recipe.version, 4);
    assert!(matches!(recipe.admission, RecipeAdmission::Unqualified));
    assert_eq!(recipe.purpose, RecipePurpose::Baseline);
}

fn pool_history_request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Shared {
            resource: SharedResourceIdentity {
                engine: engine_ids::MSSQL,
                kind: SharedResourceKind::Pool,
                namespace: NativeIdentity::new("fixture-server").qualified("kind", "azure-sql-logical-server"),
                native: NativeIdentity::new("fixture-pool"),
            },
        },
        selection: CollectionSelection::ResourceHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
        },
        budget: CollectionBudget::default(),
    }
}

#[tokio::test]
async fn the_provider_admits_only_its_supported_shared_route_without_opening_a_connection() {
    let provider = fixture_binding();
    let mut wanted = pool_history_request();
    let mut source = provider.telemetry_source(culprit_core::TelemetryRequest::Ordinary(&wanted)).unwrap();
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    wanted.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Operational);
    let mut pool_state = provider.telemetry_source(culprit_core::TelemetryRequest::Ordinary(&wanted)).unwrap();
    assert_eq!(pool_state.query_count(), 0, "construction grants no native pool authority");
    assert_eq!(pool_state.close().await, SourceShutdown::Quiescent);
    let registration = crate::registry::registration(engine_ids::MSSQL).unwrap();
    let recipes = registration.telemetry_recipes();
    let recipe = recipes.iter().find(|recipe| recipe.id == "mssql.pool-operational").unwrap();
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    let CollectionSubject::Shared { resource } = &mut wanted.subject else { unreachable!() };
    resource.kind = SharedResourceKind::Instance;
    let mut shared_state = provider.telemetry_source(culprit_core::TelemetryRequest::Ordinary(&wanted)).unwrap();
    assert_eq!(shared_state.query_count(), 0);
    assert_eq!(shared_state.close().await, SourceShutdown::Quiescent);
    wanted.selection =
        CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters)));
    let mut instance_waits = provider.telemetry_source(culprit_core::TelemetryRequest::Ordinary(&wanted)).unwrap();
    assert_eq!(instance_waits.query_count(), 0, "construction grants no native instance wait authority");
    assert_eq!(instance_waits.close().await, SourceShutdown::Quiescent);
    let recipe = recipes.iter().find(|recipe| recipe.id == "mssql.instance-wait-counters").unwrap();
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.budget.max_queries, 8);
    let CollectionSubject::Shared { resource } = &mut wanted.subject else { unreachable!() };
    resource.kind = SharedResourceKind::Node;
    assert!(provider.telemetry_source(culprit_core::TelemetryRequest::Ordinary(&wanted)).is_err());
    wanted = pool_history_request();
    let CollectionSubject::Shared { resource } = &mut wanted.subject else { unreachable!() };
    resource.engine = engine_ids::POSTGRES;
    assert!(provider.telemetry_source(culprit_core::TelemetryRequest::Ordinary(&wanted)).is_err());
    assert_eq!(
        provider
            .telemetry_resources(&ResourceDiscoveryRequest {
                kind: SharedResourceKind::Node,
                budget: CollectionBudget::default()
            })
            .await
            .err()
            .unwrap()
            .code,
        culprit_model::error::ErrorCode::Unsupported
    );
}

#[test]
fn the_installed_tuning_recipe_keeps_its_forcing_revision_and_unqualified_admission() {
    let recipe = installed_recipe("mssql.tuning");
    assert_eq!(recipe.version, 4);
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
}

#[test]
fn selected_table_recipes_publish_unqualified_admission() {
    for id in ["mssql.columnstore-rowgroups", "mssql.table-memory"] {
        assert_eq!(installed_recipe(id).admission, RecipeAdmission::Unqualified);
    }
}

#[test]
fn the_closed_pool_route_is_only_an_unqualified_baseline_recipe_not_a_measured_or_automatic_admission() {
    let recipe = installed_recipe("mssql.pool-operational");
    assert!(matches!(recipe.admission, RecipeAdmission::Unqualified));
    assert_eq!(recipe.purpose, RecipePurpose::Baseline);
    assert_eq!(recipe.budget.max_queries, 22);
    assert_eq!(recipe.version, 2);
}

#[test]
fn focused_blocking_publishes_the_native_budget_and_selected_revision() {
    let registration = crate::registry::registration(engine_ids::MSSQL).unwrap();
    let recipes = registration.telemetry_recipes();
    let recipe = recipes.iter().find(|recipe| recipe.id == "mssql.blocking").unwrap();
    assert_eq!(recipe.selector, RecipeSelector::Focused(FocusedRecipeKind::Blocking));
    assert_eq!(
        recipe.version, 3,
        "Root-owned revision: two selected native endpoint reads invalidate revision2 receipts"
    );
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.budget, culprit_mssql_provider::capture_budgets::blocking(&CollectionBudget::upper_limits()));
    assert!(
        matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)),
        "source-validated built-in safety is distinct from measured-cost authority"
    );
    assert!(recipes.iter().all(|recipe| !matches!(recipe.admission, RecipeAdmission::Measured(_))));
}

#[test]
fn foreign_runtime_distributions_and_session_memory_are_rejected_before_native_work() {
    let provider = fixture_binding();
    for subject in [
        CollectionSubject::Database,
        CollectionSubject::Shared {
            resource: SharedResourceIdentity {
                engine: engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("native-namespace"),
                native: NativeIdentity::new("native-instance"),
            },
        },
    ] {
        for dataset in [MysqlDataset::RuntimeDistributions, MysqlDataset::SessionMemory] {
            let request = CollectionRequest {
                subject: subject.clone(),
                selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mysql(dataset))),
                budget: CollectionBudget::default(),
            };
            let error = provider
                .telemetry_source(culprit_core::TelemetryRequest::Ordinary(&request))
                .err()
                .expect("no distribution source is implemented");
            assert_eq!(error.code, culprit_model::error::ErrorCode::Unsupported);
            assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn constructing_the_profile_does_not_open_a_connection_or_query() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::CurrentRequestMemory,
        ))),
        budget: CollectionBudget { page_rows: 1, ..Default::default() },
    };
    let mut source = fixture_binding().telemetry_source(culprit_core::TelemetryRequest::Ordinary(&request)).unwrap();
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 0);
}

#[test]
fn output_grant_retention_matches_the_installed_memory_recipe() {
    let recipe = installed_recipe("mssql.current-request-memory");
    assert_eq!(recipe.version, 7);
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.selector, SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention).selector());
}
