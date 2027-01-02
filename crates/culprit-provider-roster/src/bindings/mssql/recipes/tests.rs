use super::*;
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::SnapshotInput;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql_host::native::capture_budgets as budgets;
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::RecipeSubject;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown};
mod profiles;
mod selections;
use crate::mssql::{MssqlBinding, saved::foreign_dataset, telemetry_routes::recorded::asked_after_a_server};
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_model::{NativeIdentity, SharedResourceKind};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql_host::native::MssqlProvider;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_portable_roster::engine_ids;
use selections::{selection, source_read, worker_request};
use std::collections::BTreeSet;

#[test]
fn registered_source_versions_include_native_acquisition_policy_revisions() {
    let recipes = declarations();
    let revised = recipes
        .iter()
        .filter(|recipe| recipe.version != 1)
        .map(|recipe| {
            let builtin = builtin_safety::builtin_safety_ids().contains(recipe.id.as_str());
            assert_eq!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)), builtin, "{}", recipe.id);
            (recipe.id.as_str(), recipe.version)
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        revised,
        BTreeSet::from([
            ("mssql.change-feed", 2),
            ("mssql.full-text-populations", 2),
            ("mssql.table-memory", 2),
            ("mssql.database-performance-counters", 5),
            ("mssql.suspect-pages", 6),
            ("mssql.agent-jobs", 5),
            ("mssql.hyperscale-log-components", 5),
            ("mssql.query-history", 12),
            ("mssql.resource-history", 4),
            ("mssql.managed-instance-resource-history", 2),
            ("mssql.pool-resource-history", 2),
            ("mssql.deadlock-history", 5),
            ("mssql.system-health-deadlocks", 6),
            ("mssql.activity", 13),
            ("mssql.blocking", 7),
            ("mssql.page-wait-targets", 8),
            ("mssql.page-wait-tasks", 11),
            ("mssql.shared-tempdb-page-wait-targets", 9),
            ("mssql.focused-page-wait", 7),
            ("mssql.focused-page-task-holders", 11),
            ("mssql.focused-page-wait-writers", 8),
            ("mssql.focused-shared-tempdb-page-wait", 10),
            ("mssql.focused-compiler-admission", 7),
            ("mssql.focused-shared-compiler-admission", 7),
            ("mssql.current-request-work", 4),
            ("mssql.current-execution-profile", 6),
            ("mssql.current-request-memory", 10),
            ("mssql.focused-request-memory", 11),
            ("mssql.cache-entry-memory", 3),
            ("mssql.task-space", 9),
            ("mssql.worker-starvation", 3),
            ("mssql.cleanup", 5),
            ("mssql.columnstore-rowgroups", 3),
            ("mssql.cdc", 3),
            ("mssql.backup-history", 4),
            ("mssql.operational", 16),
            ("mssql.shared-operational", 14),
            ("mssql.pool-operational", 4),
            ("mssql.memory-failures", 5),
            ("mssql.native-failures", 4),
            ("mssql.database-native-failures", 2),
            ("mssql.plan-cache-summary", 2),
            ("mssql.missing-indexes", 3),
            ("mssql.tuning", 7),
            ("mssql.wait-counters", 3),
            ("mssql.instance-wait-counters", 2),
            ("mssql.replication", 6),
            ("mssql.readable-secondary-recovery", 5),
            ("mssql.settings", 9),
            ("mssql.statement-grants", 3),
            ("mssql.index-operations", 6),
            ("mssql.tables", 12),
            ("mssql.foreign-keys", 5),
            ("mssql.columns", 4),
            ("mssql.statistics", 6),
            ("mssql.indexes", 10),
            ("mssql.check-constraints", 5),
            ("mssql.query-compilation", 9),
            ("mssql.cached-runtime", 4),
            ("mssql.objects", 4),
            ("mssql.triggers", 5),
            ("mssql.partitions", 5),
            ("mssql.cached-definitions", 9),
            ("mssql.retained-plans", 11),
            ("mssql.statement-definitions", 2),
        ])
    );
}

/// A recipe that doesn't say it counts as one that adds to every shortage, and that's only right for an engine that
/// never checks the load of its server.
#[test]
fn every_recipe_of_sql_server_says_what_its_row_adds_to() {
    for recipe in declarations() {
        let row = DECLARED.iter().find(|read| read.id == recipe.id && read.version == recipe.version).unwrap();
        assert_eq!(recipe.uses, Some(row.uses.added()), "{}", recipe.id);
    }
}

fn subject(kind: RecipeSubject) -> CollectionSubject {
    match kind {
        RecipeSubject::Database | RecipeSubject::DatabaseWhenAsked => CollectionSubject::Database,
        RecipeSubject::Shared(SharedResourceKind::Pool) => {
            CollectionSubject::Shared { resource: selections::waiting_pool().0.target.shared().unwrap().clone() }
        }
        RecipeSubject::Shared(kind) => CollectionSubject::Shared {
            resource: SharedResourceIdentity {
                engine: engine_ids::MSSQL,
                kind,
                namespace: NativeIdentity::new("native-namespace"),
                native: NativeIdentity::new("native-resource"),
            },
        },
    }
}
fn selected_subject(id: &str, kind: RecipeSubject, selection: &mut CollectionSelection) -> CollectionSubject {
    if let (
        RecipeSubject::Shared(expected),
        CollectionSelection::Snapshot { input: Some(SnapshotInput::Focused { focus, partition }), .. },
    ) = (kind, selection)
    {
        let original = &focus.participant().partition;
        let SourcePartition::InstanceLocal { member: Some(resource), .. } = original else {
            panic!("a shared follow-up needs the original instance member")
        };
        assert_eq!(resource.kind, expected, "{id}");
        *partition = Some(Box::new(original.clone()));
        CollectionSubject::Shared { resource: resource.clone() }
    } else {
        subject(kind)
    }
}
fn unused_provider(host: &str) -> MssqlBinding {
    MssqlBinding::bind(
        MssqlProvider::new(&culprit_protocol::connection::ConnectionSpec {
            engine: Some(engine_ids::MSSQL),
            host: host.into(),
            port: Some(1433),
            database: Some("fixture".into()),
            user: Some("unused".into()),
            ..Default::default()
        })
        .unwrap(),
    )
}

#[tokio::test]
async fn every_declared_recipe_uses_exactly_one_actual_constructor_without_native_work() {
    let declarations = declarations();
    assert!(!declarations.is_empty());
    let mut ids = BTreeSet::new();
    let mut refused = Vec::new();
    for (registration, descriptor) in registrations().zip(&declarations) {
        assert!(descriptor.is_valid(), "{}", descriptor.id);
        assert!(ids.insert(&descriptor.id));
        assert!(!matches!(descriptor.admission, RecipeAdmission::Measured(_)));
        assert_eq!(descriptor.version, registration.read.version);
        for &kind in registration.read.subjects {
            let request = match asked_after_a_server(descriptor, kind).await {
                Some(request) => request,
                None => {
                    let mut selection = selection(descriptor.selector.clone());
                    let subject = selected_subject(&descriptor.id, kind, &mut selection);
                    if descriptor.selector == SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector() {
                        selection = worker_request(&subject).selection;
                    }
                    CollectionRequest { subject, selection, budget: descriptor.budget.clone() }
                }
            };
            assert!(descriptor.accepts(&request));
            assert_eq!(registrations().filter(|entry| entry.accepts(&request)).count(), 1, "{}", descriptor.id);
            let source = match unused_provider("fixture.invalid").telemetry_source(TelemetryRequest::Ordinary(&request))
            {
                Ok(source) => source,
                Err(error) => {
                    refused.push(format!("{} / {kind:?}: {error:?}", descriptor.id));
                    continue;
                }
            };
            assert_eq!(source.query_count(), 0, "{}", descriptor.id);
            assert!(source.read_metrics().is_none_or(|metrics| metrics.active_tasks == 0));
            // Drop owns an unused native session; the constructor has not acquired a connection.
            drop(source);
            let mut only_setup = request.clone();
            only_setup.budget.max_queries = 1;
            let provider = unused_provider("fixture.invalid");
            let Err(error) = provider.telemetry_source(TelemetryRequest::Ordinary(&only_setup)) else {
                panic!("{} accepted no allowance for a source query after owned setup", descriptor.id);
            };
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit, "{}", descriptor.id);
            assert_eq!(provider.0.source_shutdown(), SourceShutdown::Quiescent, "{}", descriptor.id);
        }
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}

#[test]
fn a_focused_selector_can_never_fall_back_to_the_broad_page_population() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: selection(RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql::focused_recipe::MssqlFocusedRecipeKind::PageWait,
        ))),
        budget: CollectionBudget::default(),
    };
    let selected = registrations().filter(|recipe| recipe.accepts(&request)).collect::<Vec<_>>();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].read.id, "mssql.focused-page-wait");
    assert_eq!(selected[0].read.purpose, RecipePurpose::Investigation);
    assert!(
        !RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::PageWaitTargets
        ))))
        .matches(&request)
    );
    let budget = selected[0].descriptor().budget;
    assert_eq!(budget.max_snapshot_rows, 1);
    assert_eq!(budget.page_rows, 1);
    assert_eq!(budgets::after_setup(budget).unwrap().max_queries, 21, "two of them read what everybody ran who waited");
}

#[test]
fn unregistered_datasets_or_subjects_return_unsupported_without_a_native_connection() {
    for (dataset, kind) in [
        (foreign_dataset("mysql", "runtime-distributions"), RecipeSubject::Database),
        (SnapshotDataset::StatementCounters, RecipeSubject::Database),
        (SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MemoryFailures)), RecipeSubject::Database),
        (
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            RecipeSubject::Shared(SharedResourceKind::Pool),
        ),
    ] {
        let request = CollectionRequest {
            subject: subject(kind),
            selection: CollectionSelection::plain_snapshot(dataset),
            budget: CollectionBudget::default(),
        };
        assert!(registrations().all(|recipe| !recipe.accepts(&request)));
        let error =
            unused_provider("fixture.invalid").telemetry_source(TelemetryRequest::Ordinary(&request)).err().unwrap();
        assert_eq!(error.code, culprit_model::error::ErrorCode::Unsupported);
    }
    // Pool Operational does not authorize native process CPU collection: its request is itself invalid.
    let invalid_pool_cpu = CollectionRequest {
        subject: subject(RecipeSubject::Shared(SharedResourceKind::Pool)),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::ProcessCpu,
        ))),
        budget: CollectionBudget::default(),
    };
    assert!(registrations().all(|recipe| !recipe.accepts(&invalid_pool_cpu)));
    let error = unused_provider("fixture.invalid")
        .telemetry_source(TelemetryRequest::Ordinary(&invalid_pool_cpu))
        .err()
        .unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
}

#[test]
fn configured_system_health_declares_bounded_shared_baseline_safety_with_finite_client_fences() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.system-health-deadlocks").unwrap();
    assert_eq!(recipe.subjects, [RecipeSubject::Shared(SharedResourceKind::Instance)]);
    assert_eq!(recipe.purpose, RecipePurpose::Baseline);
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(
        recipe.budget.max_queries, 26,
        "16 steps in the files, nine queries beside them and one session SET batch, so it still counts as a poll"
    );
    assert_eq!(recipe.budget.max_snapshot_rows, 50);
    assert_eq!(recipe.budget.statement_timeout_ms, 1000);
    assert_eq!(recipe.budget.total_timeout_ms, 15000);
}

#[test]
fn an_ordinary_writer_snapshot_without_original_selectors_is_rejected_before_a_factory_can_open() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::PageWaitWriters,
        ))),
        budget: CollectionBudget::default(),
    };
    assert_eq!(CollectionStop::from_error(&request.validate().unwrap_err()), CollectionStop::InvalidPage);
    assert!(registrations().all(|recipe| !recipe.accepts(&request)));
    let error =
        unused_provider("fixture.invalid").telemetry_source(TelemetryRequest::Ordinary(&request)).err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
}

#[test]
fn specialized_descriptors_take_their_envelopes_from_native_profile_owners() {
    let page = declarations().into_iter().find(|descriptor| descriptor.id == "mssql.page-wait-targets").unwrap();
    assert_eq!(budgets::after_setup(page.budget).unwrap().max_queries, 19);
    let activity = declarations().into_iter().find(|descriptor| descriptor.id == "mssql.activity").unwrap();
    assert_eq!(activity.budget, budgets::bounded("mssql.activity", &CollectionBudget::upper_limits()));
    let oom = declarations().into_iter().find(|descriptor| descriptor.id == "mssql.memory-failures").unwrap();
    assert_eq!(oom.budget.max_queries, 11, "eight native phases, two snapshot clocks and one possible session SET");
}

#[test]
fn query_history_caps_native_work_and_preserves_a_stricter_caller_budget() {
    let recipe = registrations().find(|recipe| recipe.read.id == "mssql.query-history").unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: selection(recipe.selector.clone()),
        budget: CollectionBudget::upper_limits(),
    };
    assert!(request.validate().is_ok());
    assert!(request.budget.max_snapshot_rows > CollectionBudget::default().max_snapshot_rows);
    let bounded = recipe.bounded_request(&request).budget;
    assert_eq!(bounded, recipe.descriptor().budget);
    assert_eq!(bounded.max_queries, 128);
    assert_eq!(bounded.statement_timeout_ms, 1_500);
    assert_eq!(bounded.total_timeout_ms, 15_000);
    let mut strict = request.clone();
    strict.budget = bounded;
    strict.budget.max_queries = 11;
    strict.budget.max_pages = 2;
    assert_eq!(recipe.bounded_request(&strict).budget, strict.budget);
    let source = unused_provider("fixture.invalid").telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    assert_eq!(source.query_count(), 0);
}

#[test]
fn native_dispatch_enforces_profile_envelopes_and_every_stricter_caller_limit() {
    let recipe = registrations().find(|recipe| recipe.read.id == "mssql.focused-page-wait").unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: selection(recipe.selector.clone()),
        budget: CollectionBudget {
            page_rows: 10_000,
            max_snapshot_rows: 100_000,
            page_bytes: 8 * 1024 * 1024,
            total_bytes: 1024 * 1024 * 1024,
            max_sql_bytes: 4 * 1024 * 1024,
            max_plan_bytes: 4 * 1024 * 1024,
            max_pages: 10_000,
            max_queries: 100_000,
            statement_timeout_ms: 60_000,
            total_timeout_ms: 900_000,
        },
    };
    assert_eq!(recipe.bounded_request(&request).budget, recipe.descriptor().budget);
    let mut strict = request;
    strict.budget = CollectionBudget {
        page_rows: 1,
        max_snapshot_rows: 1,
        page_bytes: 1024,
        total_bytes: 2048,
        max_sql_bytes: 1024,
        max_plan_bytes: 1024,
        max_pages: 1,
        max_queries: 2,
        statement_timeout_ms: 10,
        total_timeout_ms: 20,
    };
    assert_eq!(recipe.bounded_request(&strict).budget, strict.budget);
    let source = unused_provider("fixture.invalid").telemetry_source(TelemetryRequest::Ordinary(&strict)).unwrap();
    assert_eq!(source.query_count(), 0);
}

/// A resource offers a set of collections. Their order follows the recipe tables and means nothing.
pub(crate) fn in_any_order(mut collections: Vec<TelemetryCollection>) -> Vec<TelemetryCollection> {
    collections.sort_by_key(|collection| format!("{collection:?}"));
    collections
}

#[tokio::test]
async fn native_resource_discovery_derives_its_routes_from_registrations_and_observed_platform() {
    let CollectionSubject::Shared { resource: instance } = subject(RecipeSubject::Shared(SharedResourceKind::Instance))
    else {
        panic!()
    };
    for edition in [2, 3, 4, culprit_mssql::platform::ENGINE_EDITION_MANAGED_INSTANCE] {
        let collections = collections_for(&instance, edition);
        let mut expected = vec![
            TelemetryCollection::Snapshot(SnapshotDataset::Jobs),
            TelemetryCollection::DeadlockHistory,
            TelemetryCollection::Activity,
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets))),
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::CurrentRequestMemory,
            ))),
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes))),
            TelemetryCollection::Snapshot(SnapshotDataset::Operational),
        ];
        if edition != culprit_mssql::platform::ENGINE_EDITION_MANAGED_INSTANCE {
            expected.push(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::ProcessCpu,
            ))));
        }
        if edition == culprit_mssql::platform::ENGINE_EDITION_MANAGED_INSTANCE {
            expected.push(TelemetryCollection::ResourceHistory);
            expected.push(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::MemoryFailures,
            ))));
        }
        expected.push(TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures));
        expected.push(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WaitCounters,
        ))));
        assert_eq!(in_any_order(collections.clone()), in_any_order(expected), "native edition {edition}");
        for collection in collections {
            let request = CollectionRequest {
                subject: CollectionSubject::Shared { resource: instance.clone() },
                selection: match collection {
                    TelemetryCollection::Activity => CollectionSelection::plain_activity(),
                    TelemetryCollection::Snapshot(dataset) => CollectionSelection::plain_snapshot(dataset),
                    TelemetryCollection::ResourceHistory => CollectionSelection::ResourceHistory {
                        from: "2020-01-01T06:00:00Z".into(),
                        until: "2020-01-01T07:00:00Z".into(),
                    },
                    TelemetryCollection::DeadlockHistory => CollectionSelection::DeadlockHistory {
                        from: "2020-01-01T06:00:00Z".into(),
                        until: "2020-01-01T07:00:00Z".into(),
                        after: None,
                    },
                    _ => panic!("registered instance snapshots"),
                },
                budget: CollectionBudget::default(),
            };
            let registration = registrations().find(|entry| entry.accepts(&request)).unwrap();
            let builtin = builtin_safety::builtin_safety_ids().contains(registration.read.id);
            assert_eq!(matches!(registration.descriptor().admission, RecipeAdmission::BuiltinSafety(_)), builtin);
            let mut source = unused_provider("never-connect.fixture.invalid")
                .telemetry_source(TelemetryRequest::Ordinary(&request))
                .unwrap();
            assert_eq!(source.query_count(), 0, "discovery is not native acquisition or approval");
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }
    let CollectionSubject::Shared { resource: pool } = subject(RecipeSubject::Shared(SharedResourceKind::Pool)) else {
        panic!()
    };
    assert_eq!(
        in_any_order(collections_for(&pool, culprit_mssql::platform::ENGINE_EDITION_AZURE_SQL_DATABASE)),
        in_any_order(vec![
            TelemetryCollection::ResourceHistory,
            TelemetryCollection::Snapshot(SnapshotDataset::Operational),
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MemoryFailures))),
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters))),
            TelemetryCollection::Snapshot(SnapshotDataset::Settings)
        ])
    );
}

#[test]
fn hyperscale_component_source_is_independent_and_does_not_grant_automatic_production_admission() {
    let declarations = declarations();
    let recipe = declarations.iter().find(|recipe| recipe.id == "mssql.hyperscale-log-components").unwrap();
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.budget.max_queries, 11, "ten reader queries and one possible session SET batch");
    assert_eq!(
        recipe.selector,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::HyperscaleLogComponents
        ))))
    );
}

#[test]
fn cleanup_recipe_keeps_its_local_three_family_envelope_separate_from_azure_operational() {
    let recipes = declarations();
    let cleanup = recipes.iter().find(|recipe| recipe.id == "mssql.cleanup").unwrap();
    assert_eq!(cleanup.version, 5);
    assert_eq!(cleanup.purpose, RecipePurpose::Baseline);
    assert!(matches!(cleanup.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(cleanup.subjects, vec![RecipeSubject::Database]);
    assert_eq!(
        cleanup.budget.max_queries,
        budgets::bounded("mssql.cleanup", &CollectionBudget::upper_limits()).max_queries
    );
    assert_eq!(cleanup.budget.max_snapshot_rows, 3);
    assert_eq!(cleanup.budget.page_rows, 3);
    assert_eq!(cleanup.budget.page_bytes, 32 * 1024);
    assert_eq!(cleanup.budget.total_bytes, 32 * 1024);
    assert_eq!(cleanup.budget.statement_timeout_ms, 1_000);
    assert_eq!(cleanup.budget.total_timeout_ms, 15_000);
    assert_ne!(cleanup.selector, recipes.iter().find(|recipe| recipe.id == "mssql.operational").unwrap().selector);
}

#[test]
fn cdc_recipe_is_manual_unqualified_and_keeps_its_own_paid_native_roster() {
    let recipes = declarations();
    let cdc = recipes.iter().find(|recipe| recipe.id == "mssql.cdc").unwrap();
    assert_eq!(cdc.version, 3);
    assert_eq!(cdc.purpose, RecipePurpose::Investigation);
    assert_eq!(cdc.admission, RecipeAdmission::Unqualified);
    assert_eq!(cdc.subjects, vec![RecipeSubject::Database]);
    assert_eq!(
        cdc.selector,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::Cdc
        ))))
    );
    assert_eq!(cdc.budget.max_queries, 13, "twelve reader queries and one possible session SET batch");
    assert_eq!(cdc.budget.max_snapshot_rows, 98);
    assert_eq!(cdc.budget.page_rows, 32);
    assert_eq!(cdc.budget.page_bytes, 64 * 1024);
    assert_eq!(cdc.budget.total_bytes, 256 * 1024);
    assert_eq!(cdc.budget.statement_timeout_ms, 1000);
    assert_eq!(cdc.budget.total_timeout_ms, 5000);
}

#[test]
fn backup_history_is_an_explicit_manual_profile_with_no_baseline_or_cost_approval() {
    let recipes = declarations();
    let recipe = recipes.iter().find(|recipe| recipe.id == "mssql.backup-history").unwrap();
    assert_eq!(recipe.version, 4);
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.subjects, vec![RecipeSubject::Database]);
    assert_eq!(
        recipe.selector,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::BackupHistory
        ))))
    );
    assert_eq!(recipe.budget.max_queries, 14, "thirteen reader queries and one possible session SET batch");
    assert_eq!(recipe.budget.max_snapshot_rows, 64);
    assert_eq!(recipe.budget.page_rows, 16);
    assert_eq!(recipe.budget.page_bytes, 256 * 1024);
    assert_eq!(recipe.budget.total_bytes, 512 * 1024);
    assert_eq!(recipe.budget.statement_timeout_ms, 1000);
    assert_eq!(recipe.budget.total_timeout_ms, 5000);
}

#[test]
fn selected_columnstore_rowgroups_recipe_requires_native_target_and_stays_manual_unqualified() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.columnstore-rowgroups").unwrap();
    assert_eq!(recipe.version, 3);
    assert_eq!(
        recipe.selector,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql::focused_recipe::MssqlFocusedRecipeKind::ColumnstoreRowgroups
        ))
    );
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.budget.max_snapshot_rows, 128);
    assert_eq!(recipe.budget.max_queries, 12, "eleven reader queries and one possible session SET batch");
    assert_eq!(recipe.budget.statement_timeout_ms, 1000);
    assert_eq!(recipe.budget.total_timeout_ms, 5000);
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: selection(recipe.selector.clone()),
        budget: CollectionBudget::default(),
    };
    let source = unused_provider("original.invalid").telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    assert_eq!(source.query_count(), 0);
    let broad = CollectionRequest {
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::ColumnstoreRowgroups,
        ))),
        ..request
    };
    assert!(unused_provider("original.invalid").telemetry_source(TelemetryRequest::Ordinary(&broad)).is_err());
}

#[test]
fn settings_local_profile_advertises_only_the_existing_native_budget_without_cost_approval() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.settings").unwrap();
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.subjects, [RecipeSubject::Database]);
    assert_eq!(recipe.budget, culprit_mssql::catalog::settings::bounded_budget(&CollectionBudget::ordinary_read()));
}

#[test]
fn selected_database_performance_counters_are_manual_unqualified_and_bounded_independently_of_shared_total() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.database-performance-counters").unwrap();
    assert_eq!(recipe.version, 5);
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.subjects, [RecipeSubject::Database]);
    assert_eq!(
        recipe.selector,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::DatabasePerformanceCounters
        ))))
    );
    assert_eq!(recipe.budget, culprit_mssql::local_point::database_counter_budget(&CollectionBudget::upper_limits()));
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::DatabasePerformanceCounters,
        ))),
        budget: CollectionBudget::default(),
    };
    assert_eq!(ordinary(&request).unwrap().0.id, "mssql.database-performance-counters");
    let source = unused_provider("original.invalid").telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    assert_eq!(source.query_count(), 0);
}

#[test]
fn shared_memory_failures_select_the_native_counter_reader() {
    let request = CollectionRequest {
        subject: subject(RecipeSubject::Shared(SharedResourceKind::Pool)),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::MemoryFailures,
        ))),
        budget: CollectionBudget::default(),
    };
    assert_eq!(ordinary(&request).unwrap().0.id, "mssql.memory-failures");
}

#[test]
fn suspect_page_history_is_one_local_point_without_operational_expansion() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.suspect-pages").unwrap();
    assert_eq!(recipe.version, 6);
    assert_eq!(recipe.purpose, RecipePurpose::Baseline);
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.subjects, [RecipeSubject::Database]);
    assert_eq!(
        recipe.selector,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::SuspectPages
        ))))
    );
    assert_eq!(recipe.budget, culprit_mssql::local_point::database_counter_budget(&CollectionBudget::upper_limits()));
    let shared = CollectionRequest {
        subject: subject(RecipeSubject::Shared(SharedResourceKind::Instance)),
        selection: selection(recipe.selector.clone()),
        budget: recipe.budget.clone(),
    };
    assert!(!recipe.accepts(&shared));
    assert!(unused_provider("fixture.invalid").telemetry_source(TelemetryRequest::Ordinary(&shared)).is_err());
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::SuspectPages,
        ))),
        budget: CollectionBudget::default(),
    };
    let source = unused_provider("original.invalid").telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    assert_eq!(source.query_count(), 0);
}

#[test]
fn selected_table_memory_recipe_uses_actual_bounded_factory_and_remains_manual_unqualified() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.table-memory").unwrap();
    assert_eq!(recipe.version, 2);
    assert_eq!(
        recipe.selector,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql::focused_recipe::MssqlFocusedRecipeKind::TableMemory
        ))
    );
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.subjects, [RecipeSubject::Database]);
    assert_eq!(recipe.budget.max_queries, 12);
    assert_eq!(recipe.budget.max_snapshot_rows, 1);
    assert_eq!(recipe.budget.page_rows, 1);
    assert_eq!(recipe.budget.page_bytes, 64 * 1024);
    assert_eq!(recipe.budget.total_bytes, 64 * 1024);
    assert_eq!(recipe.budget.statement_timeout_ms, 1000);
    assert_eq!(recipe.budget.total_timeout_ms, 5000);
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: selection(recipe.selector.clone()),
        budget: CollectionBudget::default(),
    };
    let source = unused_provider("original.invalid").telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    assert_eq!(source.query_count(), 0);
    let broad = CollectionRequest {
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::TableMemory,
        ))),
        ..request
    };
    assert!(unused_provider("original.invalid").telemetry_source(TelemetryRequest::Ordinary(&broad)).is_err());
}

#[test]
fn pool_governance_settings_are_one_closed_investigation_recipe_with_a_total_including_setup() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.resource-pool-settings").unwrap();
    assert_eq!(recipe.subjects, vec![RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Pool)]);
    assert_eq!(recipe.selector, crate::mssql::selections::resource_pool_settings_selector());
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.budget.max_queries, 10, "a readable copy also says when its process started");
    assert_eq!(budgets::after_setup(recipe.budget.clone()).unwrap().max_queries, 9);
    let original =
        CollectionBudget { max_queries: 7, total_timeout_ms: 1500, statement_timeout_ms: 500, ..Default::default() };
    let bounded = culprit_mssql::resources::pool::settings::bounded_budget(&original);
    assert_eq!(bounded.max_queries, 7);
    assert_eq!(bounded.total_timeout_ms, 1500);
    assert_eq!(bounded.statement_timeout_ms, 500);
}

#[test]
fn managed_instance_history_is_an_explicit_native_profile_with_a_single_total_including_setup() {
    let recipes = declarations();
    let recipe = recipes.iter().find(|recipe| recipe.id == "mssql.managed-instance-resource-history").unwrap();
    assert_eq!(recipe.version, 2);
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.subjects, [RecipeSubject::Shared(SharedResourceKind::Instance)]);
    assert_eq!(recipe.selector, RecipeSelector::Collection(TelemetryCollection::ResourceHistory));
    assert_eq!(recipe.budget.max_queries, 12);
    assert_eq!(budgets::after_setup(recipe.budget.clone()).unwrap().max_queries, 11);
    assert_eq!(recipe.budget.statement_timeout_ms, 1000);
    assert_eq!(recipe.budget.total_timeout_ms, 5000);
    assert_eq!(recipe.budget.max_snapshot_rows, 512);
    assert_eq!(recipe.budget.page_bytes, 128 * 1024);
    let baseline = recipes.iter().find(|recipe| recipe.id == "mssql.resource-history").unwrap();
    assert_eq!(baseline.version, 4);
    assert_eq!(baseline.subjects, [RecipeSubject::Database]);
}

#[test]
fn change_feed_recipe_is_independent_manual_unqualified_and_pays_one_setup_inside_the_total() {
    let recipe = declarations().into_iter().find(|r| r.id == "mssql.change-feed").unwrap();
    assert_eq!(recipe.version, 2);
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.subjects, [RecipeSubject::Database]);
    assert_eq!(
        recipe.selector,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::ChangeFeed
        ))))
    );
    assert_eq!(recipe.budget.max_queries, 13);
    assert_eq!(recipe.budget.max_snapshot_rows, 98);
    assert_eq!(recipe.budget.page_rows, 32);
    assert_eq!(recipe.budget.total_bytes, 256 * 1024);
    assert_eq!(recipe.budget.statement_timeout_ms, 1000);
    assert_eq!(recipe.budget.total_timeout_ms, 5000);
}

#[test]
fn numa_node_recipe_is_one_explicit_shared_instance_profile_with_setup_inside_its_manual_unqualified_total() {
    let selector = RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(
        NativeDataset::Mssql(MssqlDataset::NumaNodes),
    )));
    let recipes = declarations();
    let selected = recipes.iter().filter(|recipe| recipe.selector == selector).collect::<Vec<_>>();
    assert_eq!(selected.len(), 1);
    let recipe = selected[0];
    assert_eq!(recipe.id, "mssql.numa-nodes");
    assert_eq!(recipe.version, 1);
    assert_eq!(recipe.subjects, [RecipeSubject::Shared(SharedResourceKind::Instance)]);
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.budget.max_queries, 11);
    assert_eq!(budgets::after_setup(recipe.budget.clone()).unwrap().max_queries, 10);
    assert_eq!(recipe.budget.statement_timeout_ms, 1000);
    assert_eq!(recipe.budget.total_timeout_ms, 5000);
    assert_eq!(recipe.budget.max_snapshot_rows, 500);
    assert_eq!(recipe.budget.page_bytes, 256 * 1024);
    assert_eq!(recipe.budget.total_bytes, 4 * 1024 * 1024);
    let ordinary = recipes.iter().find(|recipe| recipe.id == "mssql.shared-operational").unwrap();
    assert_eq!(
        ordinary.selector,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational))
    );
}

#[test]
fn pool_current_wait_baseline_is_bounded_and_distinct_from_database_waits() {
    let all = declarations();
    let recipe = all.iter().find(|recipe| recipe.id == "mssql.pool-wait-counters").unwrap();
    assert_eq!(recipe.version, 1);
    assert_eq!(recipe.purpose, RecipePurpose::Baseline);
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.subjects, vec![RecipeSubject::Shared(SharedResourceKind::Pool)]);
    assert_eq!(recipe.budget.max_queries, 9, "a readable copy also says when its process started");
    assert_eq!(recipe.budget.max_snapshot_rows, 500);
    assert_eq!(recipe.budget.statement_timeout_ms, 1000);
    assert_eq!(recipe.budget.total_timeout_ms, 15000);
    let database = all.iter().find(|recipe| recipe.id == "mssql.wait-counters").unwrap();
    assert_eq!(database.subjects, vec![RecipeSubject::Database]);
}

#[test]
fn boxed_cpu_recipe_is_explicit_shared_instance_only_and_reserves_setup_inside_ten() {
    let selector = RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(
        NativeDataset::Mssql(MssqlDataset::ProcessCpu),
    )));
    let descriptors = declarations();
    let descriptor = descriptors.iter().find(|recipe| recipe.selector == selector).unwrap();
    assert_eq!(descriptor.purpose, RecipePurpose::Investigation);
    assert_eq!(descriptor.admission, RecipeAdmission::Unqualified);
    for edition in [2, 3, 4] {
        assert!(
            collections_for(
                &match subject(RecipeSubject::Shared(SharedResourceKind::Instance)) {
                    CollectionSubject::Shared { resource } => resource,
                    _ => panic!(),
                },
                edition
            )
            .contains(&TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::ProcessCpu
            ))))
        );
    }
    let caller = CollectionBudget::upper_limits();
    let bounded = budgets::bounded("mssql.process-cpu", &caller);
    assert_eq!(bounded.max_queries, 10);
    assert_eq!(bounded.max_snapshot_rows, 69);
    assert_eq!(bounded.page_bytes, 64 * 1024);
    assert_eq!(bounded.total_bytes, 256 * 1024);
    assert_eq!(budgets::after_setup(bounded).unwrap().max_queries, 9);
}

#[test]
fn worker_starvation_is_question_only_unqualified_and_preserves_the_setup_in_its_total() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.worker-starvation").unwrap();
    assert_eq!(recipe.version, 3);
    assert_eq!(recipe.selector, SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector());
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(
        recipe.subjects,
        vec![
            RecipeSubject::Database,
            RecipeSubject::Shared(SharedResourceKind::Instance),
            RecipeSubject::Shared(SharedResourceKind::Node),
            RecipeSubject::Shared(SharedResourceKind::Pool)
        ]
    );
    // Four ownership checks, a load check, the worker batch and at most two text reads.
    let native_statements = 4 + 1 + 1 + 2;
    assert_eq!(recipe.budget.max_queries, native_statements + 1);
    assert_eq!(budgets::after_setup(recipe.budget).unwrap().max_queries, native_statements);
}

#[test]
fn declared_node_followup_does_not_open_an_ordinary_or_foreign_provider_source() {
    let registration = registrations().find(|entry| entry.read.id == "mssql.worker-starvation").unwrap();
    let node = subject(RecipeSubject::Shared(SharedResourceKind::Node));
    let mut request = worker_request(&node);
    assert!(registration.accepts(&request));
    let source = unused_provider("fixture.invalid").telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    assert_eq!(source.query_count(), 0);
    drop(source);

    request.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Operational);
    assert!(!registrations().any(|entry| entry.accepts(&request)));
    assert!(unused_provider("fixture.invalid").telemetry_source(TelemetryRequest::Ordinary(&request)).is_err());

    let subject = subject(RecipeSubject::Shared(SharedResourceKind::Node));
    let mut request = worker_request(&subject);
    let CollectionSubject::Shared { resource } = &mut request.subject else { panic!() };
    resource.engine = engine_ids::POSTGRES;
    assert!(!registrations().any(|entry| entry.accepts(&request)));
    assert!(unused_provider("fixture.invalid").telemetry_source(TelemetryRequest::Ordinary(&request)).is_err());
}

#[test]
fn the_databases_of_a_pool_answer_for_the_workers_that_they_share() {
    let registration = registrations().find(|entry| entry.read.id == "mssql.worker-starvation").unwrap();
    let request = worker_request(&subject(RecipeSubject::Shared(SharedResourceKind::Pool)));
    assert!(registration.accepts(&request));
    let source = unused_provider("fixture.invalid").telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    assert_eq!(source.query_count(), 0);
}

#[test]
fn local_file_census_registration_keeps_ordinary_bounds_and_unqualified_admission() {
    let registration = registrations().find(|recipe| recipe.read.id == "mssql.operational").unwrap();
    assert_eq!(registration.read.editions, [2, 3, 4, 5, 8]);
    assert_eq!(registration.read.subjects, [RecipeSubject::Database]);
    let descriptor = registration.descriptor();
    assert_eq!(descriptor.purpose, RecipePurpose::Baseline);
    assert!(matches!(descriptor.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(descriptor.budget, budgets::bounded("mssql.operational", &CollectionBudget::upper_limits()));
    assert_eq!(descriptor.version, 16);
    for max_queries in [1, 7, 23, 24, 64] {
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
            budget: CollectionBudget { max_queries, ..Default::default() },
        };
        assert!(descriptor.accepts(&request));
    }
}

#[test]
fn a_list_and_a_single_catalog_read_each_have_a_limit_and_a_stricter_caller_keeps_his() {
    use culprit_mssql::{capture_recipes::CaptureLimit, dataset::LocalResourceRead, reads::DeclaredRead};
    const MIB: u32 = 1024 * 1024;
    // A list comes in parts, and each statement counts with the question about the load before it.
    let is_list = |read: &CaptureRead| matches!(read.limit, CaptureLimit::List(_));
    let catalogs = registrations()
        .filter(|registration| {
            matches!(registration.selector, RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset))
            if dataset.try_map_native(Option::<culprit_mssql::dataset::MssqlDataset>::from).and_then(LocalResourceRead::for_dataset) == Some(LocalResourceRead::Catalog))
        })
        .collect::<Vec<_>>();
    let lists = catalogs.iter().filter(|catalog| is_list(catalog.read)).count();
    assert!(lists > 0);
    let of_a_catalog =
        |read: &&DeclaredRead| LocalResourceRead::for_dataset(read.dataset()) == Some(LocalResourceRead::Catalog);
    assert_eq!(catalogs.len(), DeclaredRead::ALL.iter().filter(of_a_catalog).count());
    assert!(catalogs.len() > lists);
    for catalog in catalogs {
        let declaration = catalog.descriptor();
        // One that nobody measured yet waits for its approval.
        let is_approved = matches!(declaration.admission, RecipeAdmission::BuiltinSafety(_));
        assert_eq!(is_approved, catalog.read.builtin_safety, "{}", declaration.id);
        assert_eq!(declaration.purpose, RecipePurpose::Baseline);
        assert_eq!(declaration.subjects, [RecipeSubject::Database]);
        assert_eq!(catalog.read.editions, [2, 3, 4, 5, 8]);
        let RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset)) = catalog.selector else { panic!() };
        // Index operations come in parts as well, and have a limit of their own for the rows.
        let (queries, bytes) = match declaration.id.as_str() {
            _ if is_list(catalog.read) => (232, 128 * MIB),
            "mssql.index-operations" => (128, 32 * MIB),
            _ => (13, 32 * MIB),
        };
        assert_eq!(declaration.budget.max_queries, queries, "{}", declaration.id);
        assert_eq!(declaration.budget.total_bytes, bytes, "{}", declaration.id);
        assert_eq!(declaration.budget.statement_timeout_ms, 1_000, "{}", declaration.id);
        assert!(declaration.budget.total_timeout_ms <= 15_000, "{}", declaration.id);
        let caller = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(dataset),
            budget: CollectionBudget { max_queries: 12, statement_timeout_ms: 100, ..CollectionBudget::default() },
        };
        let selected = catalog.bounded_request(&caller);
        assert_eq!(selected.budget, caller.budget.intersection(&declaration.budget));
        assert_eq!(selected.budget.max_queries, 12);
        assert_eq!(selected.budget.statement_timeout_ms, 100);
        assert_eq!(selected.budget.page_rows, 250);
        assert_eq!(selected.budget.total_bytes, bytes.min(caller.budget.total_bytes));
    }
}

#[test]
fn only_the_read_of_the_tasks_space_is_a_question_and_also_repeated_by_itself() {
    let declarations = declarations();
    let focused = declarations
        .iter()
        .filter(|recipe| {
            matches!(
                recipe.selector,
                RecipeSelector::Focused(FocusedRecipeKind::Blocking | FocusedRecipeKind::CurrentRequestWork)
            ) || SourceReadQuestion::all().any(|question| question.selector() == recipe.selector)
        })
        .collect::<Vec<_>>();
    assert!(!focused.is_empty());
    for recipe in focused {
        let purpose = match recipe.id.as_str() {
            "mssql.task-space" => RecipePurpose::Both,
            _ => RecipePurpose::Investigation,
        };
        assert_eq!(recipe.purpose, purpose, "{}", recipe.id);
        let builtin = builtin_safety::builtin_safety_ids().contains(recipe.id.as_str());
        assert_eq!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)), builtin, "{}", recipe.id);
    }
}

#[test]
fn instance_activity_declares_only_closed_native_routes_and_keeps_original_database_subject_and_limits() {
    let catalog = declarations();
    let original = catalog.iter().find(|recipe| recipe.id == "mssql.activity").unwrap();
    let instance = catalog.iter().find(|recipe| recipe.id == "mssql.instance-activity").unwrap();
    assert_eq!(original.subjects, [RecipeSubject::Database]);
    assert_eq!(instance.subjects, [RecipeSubject::Shared(SharedResourceKind::Instance)]);
    assert_eq!(instance.purpose, RecipePurpose::Baseline);
    assert_eq!(instance.version, 1);
    assert!(catalog.iter().all(|recipe| recipe.id != "mssql.managed-instance-activity"));
    assert!(matches!(instance.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(instance.budget, original.budget);
    assert_eq!(instance.budget.max_queries, 10, "nine of the poll and the setup of its session");
    assert_eq!(instance.budget.max_snapshot_rows, culprit_protocol::activity::MOST_SESSIONS);
    let request = CollectionRequest {
        subject: subject(RecipeSubject::Shared(SharedResourceKind::Instance)),
        selection: CollectionSelection::plain_activity(),
        budget: instance.budget.clone(),
    };
    assert!(instance.accepts(&request));
    assert!(!original.accepts(&request));
    assert_eq!(registrations().filter(|recipe| recipe.accepts(&request)).count(), 1);
    let registration = registrations().find(|recipe| recipe.read.id == instance.id).unwrap();
    assert_eq!(registration.read.editions, culprit_mssql::platform::INSTANCE_RESOURCE_EDITIONS);
}

#[test]
fn instance_waits_are_explicit_unqualified_and_share_the_original_pool_envelope_without_rebinding_database_waits() {
    let declarations = declarations();
    let instance = declarations.iter().find(|recipe| recipe.id == "mssql.instance-wait-counters").unwrap();
    let pool = declarations.iter().find(|recipe| recipe.id == "mssql.pool-wait-counters").unwrap();
    let database = declarations.iter().find(|recipe| recipe.id == "mssql.wait-counters").unwrap();
    assert_eq!(instance.subjects, [RecipeSubject::Shared(SharedResourceKind::Instance)]);
    assert_eq!(instance.purpose, RecipePurpose::Baseline);
    assert!(matches!(instance.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(instance.version, 2);
    assert_eq!(instance.budget, pool.budget, "the shared envelope retains every existing pool ceiling");
    assert_eq!(instance.budget.max_queries, 9);
    assert_eq!(instance.budget.max_snapshot_rows, 500);
    assert_eq!(database.subjects, [RecipeSubject::Database]);
    assert!(matches!(database.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(database.budget, instance.budget);
    assert_eq!(database.version, 3);
    for kind in [
        RecipeSubject::Database,
        RecipeSubject::Shared(SharedResourceKind::Pool),
        RecipeSubject::Shared(SharedResourceKind::Instance),
    ] {
        let request = CollectionRequest {
            subject: subject(kind),
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::WaitCounters,
            ))),
            budget: CollectionBudget::default(),
        };
        assert_eq!(registrations().filter(|recipe| recipe.accepts(&request)).count(), 1);
    }
    let registration = registrations().find(|recipe| recipe.read.id == instance.id).unwrap();
    assert_eq!(registration.read.editions, culprit_mssql::platform::INSTANCE_RESOURCE_EDITIONS);
}

#[test]
fn managed_instance_settings_reuses_the_existing_database_recipe_and_never_adds_cost_or_default_admission() {
    let catalog = declarations();
    let settings = catalog.iter().find(|recipe| recipe.id == "mssql.settings").unwrap();
    assert_eq!(settings.subjects, [RecipeSubject::Database]);
    assert_eq!(settings.purpose, RecipePurpose::Baseline);
    assert!(matches!(settings.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(settings.budget.max_queries, 18);
    assert_eq!(settings.budget.max_snapshot_rows, 512);
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: CollectionBudget::default(),
    };
    assert_eq!(registrations().filter(|recipe| recipe.accepts(&request)).count(), 1);
    assert!(!catalog.iter().any(|recipe| recipe.id == "mssql.managed-instance-settings"));
    let source = unused_provider("unopened.invalid").telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    assert_eq!(source.query_count(), 0);
}
