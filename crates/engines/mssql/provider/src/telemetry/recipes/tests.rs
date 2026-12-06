use super::*;
use crate::read::ReadSession;
use culprit_core::engine_ids;
use culprit_core::telemetry::MssqlDataset;
use culprit_core::telemetry::MssqlQuestion;
use culprit_core::telemetry::MysqlDataset;
use std::collections::BTreeSet;

#[test]
fn registered_source_versions_include_native_acquisition_policy_revisions() {
    let recipes = declarations();
    let revised = recipes
        .iter()
        .filter(|recipe| recipe.version != 1)
        .map(|recipe| {
            let builtin = crate::builtin_safety::BUILTIN_SAFETY_IDS.contains(&recipe.id.as_str());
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
            ("mssql.database-performance-counters", 3),
            ("mssql.suspect-pages", 4),
            ("mssql.agent-jobs", 2),
            ("mssql.hyperscale-log-components", 4),
            ("mssql.query-history", 8),
            ("mssql.resource-history", 4),
            ("mssql.managed-instance-resource-history", 2),
            ("mssql.pool-resource-history", 2),
            ("mssql.deadlock-history", 3),
            ("mssql.system-health-deadlocks", 3),
            ("mssql.activity", 8),
            ("mssql.blocking", 3),
            ("mssql.page-wait-targets", 4),
            ("mssql.page-wait-tasks", 5),
            ("mssql.shared-tempdb-page-wait-targets", 5),
            ("mssql.focused-page-wait", 4),
            ("mssql.focused-page-task-holders", 4),
            ("mssql.focused-page-wait-writers", 5),
            ("mssql.focused-shared-tempdb-page-wait", 5),
            ("mssql.focused-compiler-admission", 4),
            ("mssql.focused-shared-compiler-admission", 4),
            ("mssql.current-request-work", 2),
            ("mssql.current-execution-profile", 3),
            ("mssql.current-request-memory", 7),
            ("mssql.focused-request-memory", 7),
            ("mssql.cache-entry-memory", 3),
            ("mssql.task-space", 6),
            ("mssql.cleanup", 5),
            ("mssql.columnstore-rowgroups", 3),
            ("mssql.cdc", 3),
            ("mssql.backup-history", 3),
            ("mssql.operational", 13),
            ("mssql.shared-operational", 13),
            ("mssql.pool-operational", 2),
            ("mssql.memory-failures", 3),
            ("mssql.plan-cache-summary", 2),
            ("mssql.missing-indexes", 3),
            ("mssql.tuning", 4),
            ("mssql.wait-counters", 3),
            ("mssql.instance-wait-counters", 2),
            ("mssql.replication", 4),
            ("mssql.settings", 8),
            ("mssql.statement-grants", 3),
            ("mssql.index-operations", 3),
            ("mssql.tables", 9),
            ("mssql.foreign-keys", 3),
            ("mssql.columns", 3),
            ("mssql.statistics", 3),
            ("mssql.indexes", 6),
            ("mssql.check-constraints", 3),
            ("mssql.query-compilation", 6),
            ("mssql.cached-runtime", 4),
            ("mssql.objects", 3),
            ("mssql.triggers", 3),
            ("mssql.partitions", 3),
            ("mssql.cached-definitions", 7),
            ("mssql.retained-plans", 9),
        ])
    );
}

fn subject(kind: RecipeSubject) -> CollectionSubject {
    match kind {
        RecipeSubject::Database => CollectionSubject::Database,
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
async fn selection(selector: RecipeSelector) -> CollectionSelection {
    let from = "2020-01-01T06:00:00Z".to_owned();
    let until = "2020-01-01T07:00:00Z".to_owned();
    match selector {
        RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution) => panic!("not a SQL Server recipe"),
        RecipeSelector::Source { collection: TelemetryCollection::Snapshot(SnapshotDataset::Settings), source }
            if source == MSSQL_POOL_SETTINGS_SOURCE =>
        {
            culprit_core::facts::mssql::resource_pool_settings_selection()
        }
        selector if selector == SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector() => {
            super::super::worker_starvation::tests::request(false).await.selection
        }
        RecipeSelector::Source { .. } => panic!("unexpected source selector"),
        RecipeSelector::Collection(TelemetryCollection::QueryHistory) => {
            CollectionSelection::QueryHistory { from, until }
        }
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory) => {
            CollectionSelection::ResourceHistory { from, until }
        }
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory) => {
            CollectionSelection::DeadlockHistory { from, until }
        }
        RecipeSelector::Collection(TelemetryCollection::Activity) => CollectionSelection::plain_activity(),
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::CurrentExecutionProfile,
        ))) => super::super::current_execution_profile::tests::request().await.selection,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery)) => {
            let (focus, execution) = crate::activity::readable_secondary_recovery::tests::focus_and_scope().await;
            CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) }
        }
        RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset)) => {
            CollectionSelection::plain_snapshot(dataset)
        }
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::PageWait,
        )) => CollectionSelection::focused_wait_snapshot(
            SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
            Box::new(crate::activity::page_targets::test_focus(&crate::activity::page_targets::tests::page_wait(
                42,
                "PAGELATCH_EX",
                "7:1:4144",
            ))),
        ),
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::PageWaitTasks,
        )) => {
            let focus = crate::activity::page_targets::holders::test_focus().await.participant;
            culprit_core::facts::mssql::page_wait_tasks_selection(
                focus.parent.capture_ref(),
                Box::new(NativeReadContext {
                    target: focus.target,
                    partition: focus.partition,
                    observed_from: focus.original_observed_at.clone(),
                    observed_until: focus.original_observed_at,
                    database_writable: focus.database_writable,
                }),
                vec![ActivityRequestSelector {
                    key: focus.original.key.clone(),
                    statement_identity: focus.statement_identity.clone(),
                }],
            )
        }
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::PageTaskHolders,
        )) => culprit_core::facts::mssql::page_task_holders_selection(Box::new(
            crate::activity::page_targets::holders::test_focus().await,
        )),
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::PageWaitWriters,
        )) => culprit_core::facts::mssql::page_wait_writers_selection(Box::new(
            crate::activity::page_targets::writers::test_focus().await,
        )),
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::RequestMemory,
        )) => CollectionSelection::focused_request_snapshot(
            SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory),
            Box::new(crate::activity::memory::focus::tests::original_focus()),
        ),
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::CompilationAdmission,
        )) => CollectionSelection::focused_request_snapshot(
            SnapshotDataset::Mssql(MssqlDataset::CompilerAdmission),
            Box::new(crate::activity::compiler_admission::tests::focus()),
        ),
        RecipeSelector::Focused(FocusedRecipeKind::MaintenanceProgress) => {
            panic!("the SQL Server catalog does not declare maintenance progress")
        }
        RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork) => {
            CollectionSelection::focused_request_snapshot(
                SnapshotDataset::CurrentRequestWork,
                Box::new(crate::activity::current_request_work::tests::focus().await),
            )
        }
        RecipeSelector::Focused(FocusedRecipeKind::Blocking) => {
            CollectionSelection::focused_blocking(Box::new(crate::activity::blocking::tests::focus().await))
        }
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::TableMemory,
        )) => culprit_core::facts::mssql::table_memory_selection(Box::new(crate::table_memory::tests::selection())),
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::FullTextPopulations,
        )) => culprit_core::facts::mssql::full_text_populations_selection(Box::new(
            crate::full_text_populations::tests::selection(),
        )),
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::ColumnstoreRowgroups,
        )) => culprit_core::facts::mssql::columnstore_rowgroups_selection(Box::new(
            crate::columnstore_rowgroups::tests::selection(),
        )),
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::CacheEntryMemory,
        )) => culprit_core::facts::mssql::cache_entry_memory_selection(Box::new(
            crate::cache_entry_memory::tests::focus().await,
        )),
        RecipeSelector::Collection(
            TelemetryCollection::Diagnostics
            | TelemetryCollection::DerivedDiagnosis
            | TelemetryCollection::CollectorConnections,
        ) => {
            panic!("collector outputs are not a native source")
        }
    }
}

#[tokio::test]
async fn every_declared_recipe_uses_exactly_one_actual_constructor_without_native_work() {
    let declarations = declarations();
    assert!(!declarations.is_empty());
    let mut ids = BTreeSet::new();
    for (registration, descriptor) in REGISTRATIONS.iter().zip(&declarations) {
        assert!(descriptor.is_valid(), "{}", descriptor.id);
        assert!(ids.insert(&descriptor.id));
        assert!(!matches!(descriptor.admission, RecipeAdmission::Measured(_)));
        assert_eq!(descriptor.version, registration.version);
        for &kind in registration.subjects {
            let mut selection = selection(descriptor.selector.clone()).await;
            let subject = subject(kind);
            if let (
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
                    focus: Some(SnapshotSelectionFocus::Wait(focus)),
                    ..
                },
                CollectionSubject::Shared { resource },
            ) = (&mut selection, &subject)
            {
                // This constructor-only fixture names an original instance member; no native authority is acquired.
                let SourcePartition::InstanceLocal { member, .. } = &mut focus.participant_mut().partition else {
                    panic!("a shared follow-up requires the original native member")
                };
                *member = Some(resource.clone());
                selection = CollectionSelection::shared_wait_snapshot(
                    SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
                    focus.clone(),
                    SourcePartition::InstanceLocal {
                        member: Some(resource.clone()),
                        epoch: Some("native-shared-generation".into()),
                    },
                );
            }
            if let (
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Mssql(MssqlDataset::CompilerAdmission),
                    focus: Some(SnapshotSelectionFocus::Request(focus)),
                    ..
                },
                CollectionSubject::Shared { resource },
            ) = (&mut selection, &subject)
            {
                // Constructor-only identity relation; no source has observed or authenticated these fixture names.
                let SourcePartition::InstanceLocal { member, .. } = &mut focus.partition else {
                    panic!("native member")
                };
                *member = Some(resource.clone());
                selection = CollectionSelection::shared_request_snapshot(
                    SnapshotDataset::Mssql(MssqlDataset::CompilerAdmission),
                    focus.clone(),
                    SourcePartition::InstanceLocal {
                        member: Some(resource.clone()),
                        epoch: Some("synthetic-shared-compiler-generation".into()),
                    },
                );
            }
            if descriptor.selector == SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector() {
                selection = super::super::worker_starvation::tests::request_for_subject(&subject).await.selection;
            }
            let request = CollectionRequest { subject, selection, budget: descriptor.budget.clone() };
            assert!(descriptor.accepts(&request));
            assert_eq!(REGISTRATIONS.iter().filter(|entry| entry.accepts(&request)).count(), 1, "{}", descriptor.id);
            let source =
                open(Arc::new(Pool::new(tiberius::Config::new(), None)), &request, "fixture.invalid".into(), 1433)
                    .unwrap_or_else(|error| panic!("{} / {:?}: {error:?}", descriptor.id, kind));
            assert_eq!(source.query_count(), 0, "{}", descriptor.id);
            assert!(source.read_metrics().is_none_or(|metrics| metrics.active_tasks == 0));
            // Drop owns an unused native session; the constructor has not acquired a connection.
            drop(source);
            let mut only_setup = request.clone();
            only_setup.budget.max_queries = 1;
            let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
            let Err(error) = open(pool.clone(), &only_setup, "fixture.invalid".into(), 1433) else {
                panic!("{} accepted no allowance for a source query after owned setup", descriptor.id);
            };
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit, "{}", descriptor.id);
            assert_eq!(pool.source_shutdown(), SourceShutdown::Quiescent, "{}", descriptor.id);
        }
    }
}

#[tokio::test]
async fn a_focused_selector_can_never_fall_back_to_the_broad_page_population() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: selection(RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::PageWait,
        )))
        .await,
        budget: CollectionBudget::default(),
    };
    let selected = REGISTRATIONS.iter().filter(|recipe| recipe.accepts(&request)).collect::<Vec<_>>();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].id, "mssql.focused-page-wait");
    assert_eq!(selected[0].purpose, RecipePurpose::Investigation);
    assert!(
        !RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::PageWaitTargets
        )))
        .matches(&request)
    );
    let budget = selected[0].descriptor().budget;
    assert_eq!(budget.max_snapshot_rows, 1);
    assert_eq!(budget.page_rows, 1);
    assert_eq!(
        budget.max_queries,
        crate::page_waits::bounded_budget(&CollectionBudget::default()).max_queries
            + crate::read::ReadSession::SESSION_SETUP_QUERIES,
    );
}

#[test]
fn unregistered_datasets_or_subjects_return_unsupported_without_a_native_connection() {
    for (dataset, kind) in [
        (SnapshotDataset::Mysql(MysqlDataset::RuntimeDistributions), RecipeSubject::Database),
        (SnapshotDataset::StatementCounters, RecipeSubject::Database),
        (SnapshotDataset::Mssql(MssqlDataset::MemoryFailures), RecipeSubject::Database),
        (SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets), RecipeSubject::Shared(SharedResourceKind::Pool)),
    ] {
        let request = CollectionRequest {
            subject: subject(kind),
            selection: CollectionSelection::plain_snapshot(dataset),
            budget: CollectionBudget::default(),
        };
        assert!(REGISTRATIONS.iter().all(|recipe| !recipe.accepts(&request)));
        let error = open(Arc::new(Pool::new(tiberius::Config::new(), None)), &request, "fixture.invalid".into(), 1433)
            .err()
            .unwrap();
        assert_eq!(error.code, culprit_core::ErrorCode::Unsupported);
    }
    // Pool Operational does not authorize native process CPU collection: its request is itself invalid.
    let invalid_pool_cpu = CollectionRequest {
        subject: subject(RecipeSubject::Shared(SharedResourceKind::Pool)),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::ProcessCpu)),
        budget: CollectionBudget::default(),
    };
    assert!(REGISTRATIONS.iter().all(|recipe| !recipe.accepts(&invalid_pool_cpu)));
    let error =
        open(Arc::new(Pool::new(tiberius::Config::new(), None)), &invalid_pool_cpu, "fixture.invalid".into(), 1433)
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
    assert_eq!(recipe.budget.max_queries, 9, "eight reader queries and one possible session SET batch");
    assert_eq!(recipe.budget.max_snapshot_rows, 50);
    assert_eq!(recipe.budget.statement_timeout_ms, 1000);
    assert_eq!(recipe.budget.total_timeout_ms, 15000);
}

#[test]
fn an_ordinary_writer_snapshot_without_original_selectors_is_rejected_before_a_factory_can_open() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::PageWaitWriters)),
        budget: CollectionBudget::default(),
    };
    assert_eq!(CollectionStop::from_error(&request.validate().unwrap_err()), CollectionStop::InvalidPage);
    assert!(REGISTRATIONS.iter().all(|recipe| !recipe.accepts(&request)));
    let error = open(Arc::new(Pool::new(tiberius::Config::new(), None)), &request, "fixture.invalid".into(), 1433)
        .err()
        .unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
}

#[test]
fn specialized_descriptors_take_their_envelopes_from_native_profile_owners() {
    let page = declarations().into_iter().find(|descriptor| descriptor.id == "mssql.page-wait-targets").unwrap();
    assert_eq!(page.budget, page_waits::bounded_budget(&CollectionBudget::upper_limits()));
    let activity = declarations().into_iter().find(|descriptor| descriptor.id == "mssql.activity").unwrap();
    assert_eq!(activity.budget, activity::bounded_budget(&CollectionBudget::upper_limits()));
    let oom = declarations().into_iter().find(|descriptor| descriptor.id == "mssql.memory-failures").unwrap();
    assert_eq!(oom.budget.max_queries, 9, "six native phases, two snapshot clocks and one possible session SET");
}

#[tokio::test]
async fn caller_defaults_do_not_silently_cap_an_explicit_larger_history_capture() {
    let recipe = REGISTRATIONS.iter().find(|recipe| recipe.id == "mssql.query-history").unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: selection(recipe.selector.clone()).await,
        budget: CollectionBudget::upper_limits(),
    };
    assert!(request.validate().is_ok());
    assert!(request.budget.max_snapshot_rows > CollectionBudget::default().max_snapshot_rows);
    assert_eq!(recipe.bounded_request(&request).budget, request.budget);
    let source =
        open(Arc::new(Pool::new(tiberius::Config::new(), None)), &request, "fixture.invalid".into(), 1433).unwrap();
    assert_eq!(source.query_count(), 0);
}

#[tokio::test]
async fn native_dispatch_enforces_profile_envelopes_and_every_stricter_caller_limit() {
    let recipe = REGISTRATIONS.iter().find(|recipe| recipe.id == "mssql.focused-page-wait").unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: selection(recipe.selector.clone()).await,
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
    let source =
        open(Arc::new(Pool::new(tiberius::Config::new(), None)), &strict, "fixture.invalid".into(), 1433).unwrap();
    assert_eq!(source.query_count(), 0);
}

#[tokio::test]
async fn native_resource_discovery_derives_its_routes_from_registrations_and_observed_platform() {
    let CollectionSubject::Shared { resource: instance } = subject(RecipeSubject::Shared(SharedResourceKind::Instance))
    else {
        panic!()
    };
    for edition in [2, 3, 4, crate::probe::ENGINE_EDITION_MANAGED_INSTANCE] {
        let collections = collections_for(&instance, edition);
        let mut expected = vec![
            TelemetryCollection::Snapshot(SnapshotDataset::Jobs),
            TelemetryCollection::DeadlockHistory,
            TelemetryCollection::Activity,
            TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets)),
            TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::NumaNodes)),
            TelemetryCollection::Snapshot(SnapshotDataset::Operational),
        ];
        if edition != crate::probe::ENGINE_EDITION_MANAGED_INSTANCE {
            expected.insert(4, TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::ProcessCpu)));
        }
        if edition == crate::probe::ENGINE_EDITION_MANAGED_INSTANCE {
            expected.insert(1, TelemetryCollection::ResourceHistory);
            expected.push(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::MemoryFailures)));
        }
        expected.push(TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures));
        expected.push(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters)));
        assert_eq!(collections, expected, "native edition {edition}");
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
                    },
                    _ => panic!("registered instance snapshots"),
                },
                budget: CollectionBudget::default(),
            };
            let registration = REGISTRATIONS.iter().find(|entry| entry.accepts(&request)).unwrap();
            let builtin = crate::builtin_safety::BUILTIN_SAFETY_IDS.contains(&registration.id);
            assert_eq!(matches!(registration.descriptor().admission, RecipeAdmission::BuiltinSafety(_)), builtin);
            let mut source = open(
                Arc::new(Pool::new(tiberius::Config::new(), None)),
                &request,
                "never-connect.fixture.invalid".into(),
                1433,
            )
            .unwrap();
            assert_eq!(source.query_count(), 0, "discovery is not native acquisition or approval");
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }
    let CollectionSubject::Shared { resource: pool } = subject(RecipeSubject::Shared(SharedResourceKind::Pool)) else {
        panic!()
    };
    assert_eq!(
        collections_for(&pool, crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE),
        vec![
            TelemetryCollection::ResourceHistory,
            TelemetryCollection::Snapshot(SnapshotDataset::Operational),
            TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::MemoryFailures)),
            TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters)),
            TelemetryCollection::Snapshot(SnapshotDataset::Settings)
        ]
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
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::HyperscaleLogComponents
        )))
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
    assert_eq!(cleanup.budget.max_queries, super::super::cleanup::MAX_QUERIES);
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
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::Cdc)))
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
    assert_eq!(recipe.version, 3);
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.subjects, vec![RecipeSubject::Database]);
    assert_eq!(
        recipe.selector,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::BackupHistory)))
    );
    assert_eq!(recipe.budget.max_queries, 13, "twelve reader queries and one possible session SET batch");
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
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::ColumnstoreRowgroups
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
        selection: culprit_core::facts::mssql::columnstore_rowgroups_selection(Box::new(
            crate::columnstore_rowgroups::tests::selection(),
        )),
        budget: CollectionBudget::default(),
    };
    let source =
        open(Arc::new(Pool::new(tiberius::Config::new(), None)), &request, "original.invalid".into(), 1433).unwrap();
    assert_eq!(source.query_count(), 0);
    let broad = CollectionRequest {
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::ColumnstoreRowgroups)),
        ..request
    };
    assert!(open(Arc::new(Pool::new(tiberius::Config::new(), None)), &broad, "original.invalid".into(), 1433).is_err());
}

#[test]
fn settings_local_profile_advertises_only_the_existing_native_budget_without_cost_approval() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.settings").unwrap();
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(recipe.subjects, [RecipeSubject::Database]);
    assert_eq!(
        recipe.budget,
        culprit_mssql_knowledge::catalog::settings::bounded_budget(&CollectionBudget::upper_limits())
    );
}

#[test]
fn selected_database_performance_counters_are_manual_unqualified_and_bounded_independently_of_shared_total() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.database-performance-counters").unwrap();
    assert_eq!(recipe.version, 3);
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.subjects, [RecipeSubject::Database]);
    assert_eq!(
        recipe.selector,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::DatabasePerformanceCounters
        )))
    );
    assert_eq!(
        recipe.budget,
        culprit_mssql_knowledge::local_point::database_counter_budget(&CollectionBudget::upper_limits())
    );
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(
            MssqlDataset::DatabasePerformanceCounters,
        )),
        budget: CollectionBudget::default(),
    };
    let source =
        open(Arc::new(Pool::new(tiberius::Config::new(), None)), &request, "original.invalid".into(), 1433).unwrap();
    assert_eq!(source.query_count(), 0);
}

#[test]
fn suspect_page_history_is_one_explicit_unqualified_local_point_without_operational_expansion() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.suspect-pages").unwrap();
    assert_eq!(recipe.version, 4);
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.subjects, [RecipeSubject::Database]);
    assert_eq!(
        recipe.selector,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::SuspectPages)))
    );
    assert_eq!(
        recipe.budget,
        culprit_mssql_knowledge::local_point::database_counter_budget(&CollectionBudget::upper_limits())
    );
    assert!(matches!(
        plan_collection(&CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::SuspectPages)),
            budget: recipe.budget.clone()
        })
        .unwrap(),
        MssqlCollectionPlan::Frozen(
            MssqlFrozenKind::LocalPoint(culprit_mssql_knowledge::local_point::LocalPoint::SuspectPages),
            _
        )
    ));
    assert!(
        !super::super::point::shared_families()
            .iter()
            .any(|family| family.source().name == crate::sources::SUSPECT_PAGES.name)
    );
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::SuspectPages)),
        budget: CollectionBudget::default(),
    };
    let source =
        open(Arc::new(Pool::new(tiberius::Config::new(), None)), &request, "original.invalid".into(), 1433).unwrap();
    assert_eq!(source.query_count(), 0);
}

#[test]
fn selected_table_memory_recipe_uses_actual_bounded_factory_and_remains_manual_unqualified() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.table-memory").unwrap();
    assert_eq!(recipe.version, 2);
    assert_eq!(
        recipe.selector,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind::TableMemory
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
        selection: culprit_core::facts::mssql::table_memory_selection(
            Box::new(crate::table_memory::tests::selection()),
        ),
        budget: CollectionBudget::default(),
    };
    let source =
        open(Arc::new(Pool::new(tiberius::Config::new(), None)), &request, "original.invalid".into(), 1433).unwrap();
    assert_eq!(source.query_count(), 0);
    let broad = CollectionRequest {
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::TableMemory)),
        ..request
    };
    assert!(open(Arc::new(Pool::new(tiberius::Config::new(), None)), &broad, "original.invalid".into(), 1433).is_err());
}

#[test]
fn pool_governance_settings_are_one_closed_investigation_recipe_with_a_total_including_setup() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.resource-pool-settings").unwrap();
    assert_eq!(recipe.subjects, vec![RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Pool)]);
    assert_eq!(recipe.selector, culprit_core::facts::mssql::resource_pool_settings_selector());
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.budget.max_queries, 9);
    assert_eq!(crate::read::ReadSession::budget_after_setup(recipe.budget.clone()).unwrap().max_queries, 8);
    let original =
        CollectionBudget { max_queries: 7, total_timeout_ms: 1500, statement_timeout_ms: 500, ..Default::default() };
    let bounded = culprit_mssql_knowledge::resources::pool::settings::bounded_budget(&original);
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
    assert_eq!(crate::read::ReadSession::budget_after_setup(recipe.budget.clone()).unwrap().max_queries, 11);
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
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::ChangeFeed)))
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
    let selector =
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::NumaNodes)));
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
    assert_eq!(crate::read::ReadSession::budget_after_setup(recipe.budget.clone()).unwrap().max_queries, 10);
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
fn pool_current_wait_recipe_is_closed_bounded_unqualified_and_distinct_from_database_baseline() {
    let all = declarations();
    let recipe = all.iter().find(|recipe| recipe.id == "mssql.pool-wait-counters").unwrap();
    assert_eq!(recipe.version, 1);
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.subjects, vec![RecipeSubject::Shared(SharedResourceKind::Pool)]);
    assert_eq!(recipe.budget.max_queries, 8);
    assert_eq!(recipe.budget.max_snapshot_rows, 500);
    assert_eq!(recipe.budget.statement_timeout_ms, 1000);
    assert_eq!(recipe.budget.total_timeout_ms, 15000);
    let database = all.iter().find(|recipe| recipe.id == "mssql.wait-counters").unwrap();
    assert_eq!(database.subjects, vec![RecipeSubject::Database]);
}

#[test]
fn boxed_cpu_recipe_is_explicit_shared_instance_only_and_reserves_setup_inside_ten() {
    let selector =
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::ProcessCpu)));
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
            .contains(&TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::ProcessCpu)))
        );
    }
    let caller = CollectionBudget::upper_limits();
    let bounded = culprit_mssql_knowledge::resources::processor_capture::ProcessorRead::ProcessCpu.budget(&caller);
    assert_eq!(bounded.max_queries, 10);
    assert_eq!(bounded.max_snapshot_rows, 69);
    assert_eq!(bounded.page_bytes, 64 * 1024);
    assert_eq!(bounded.total_bytes, 256 * 1024);
    assert_eq!(ReadSession::budget_after_setup(bounded).unwrap().max_queries, 9);
}

#[test]
fn worker_starvation_is_question_only_unqualified_and_preserves_the_setup_in_its_total() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mssql.worker-starvation").unwrap();
    assert_eq!(recipe.version, 1);
    assert_eq!(recipe.selector, SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector());
    assert_eq!(recipe.purpose, RecipePurpose::Investigation);
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(
        recipe.subjects,
        vec![
            RecipeSubject::Database,
            RecipeSubject::Shared(SharedResourceKind::Instance),
            RecipeSubject::Shared(SharedResourceKind::Node)
        ]
    );
    assert_eq!(recipe.budget.max_queries, 14);
    assert_eq!(ReadSession::budget_after_setup(recipe.budget).unwrap().max_queries, 13);
}

#[tokio::test]
async fn declared_node_followup_does_not_open_an_ordinary_or_foreign_provider_source() {
    let registration = REGISTRATIONS.iter().find(|entry| entry.id == "mssql.worker-starvation").unwrap();
    let node = subject(RecipeSubject::Shared(SharedResourceKind::Node));
    let mut request = super::super::worker_starvation::tests::request_for_subject(&node).await;
    assert!(registration.accepts(&request));
    let source =
        open(Arc::new(Pool::new(tiberius::Config::new(), None)), &request, "fixture.invalid".into(), 1433).unwrap();
    assert_eq!(source.query_count(), 0);
    drop(source);

    request.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Operational);
    assert!(!REGISTRATIONS.iter().any(|entry| entry.accepts(&request)));
    assert!(
        open(Arc::new(Pool::new(tiberius::Config::new(), None)), &request, "fixture.invalid".into(), 1433).is_err()
    );

    let subject = subject(RecipeSubject::Shared(SharedResourceKind::Node));
    let mut request = super::super::worker_starvation::tests::request_for_subject(&subject).await;
    let CollectionSubject::Shared { resource } = &mut request.subject else { panic!() };
    resource.engine = engine_ids::POSTGRES;
    assert!(!REGISTRATIONS.iter().any(|entry| entry.accepts(&request)));
    assert!(
        open(Arc::new(Pool::new(tiberius::Config::new(), None)), &request, "fixture.invalid".into(), 1433).is_err()
    );
}

#[test]
fn local_file_census_registration_keeps_ordinary_bounds_and_unqualified_admission() {
    let registration = REGISTRATIONS.iter().find(|recipe| recipe.id == "mssql.operational").unwrap();
    assert_eq!(registration.editions, [2, 3, 4, 5, 8]);
    assert_eq!(registration.subjects, [RecipeSubject::Database]);
    let descriptor = registration.descriptor();
    assert_eq!(descriptor.purpose, RecipePurpose::Baseline);
    assert!(matches!(descriptor.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!(descriptor.budget, state::operational_budget(&CollectionBudget::upper_limits()));
    assert_eq!(descriptor.version, 13);
}

#[test]
fn durable_catalogs_share_one_truthful_setup_inclusive_envelope_without_cost_approval() {
    let catalogs = REGISTRATIONS
        .iter()
        .filter(|registration| {
            matches!(registration.selector, RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset))
            if dataset.is_mssql_database_catalog())
        })
        .collect::<Vec<_>>();
    assert_eq!(catalogs.len(), 11);
    for catalog in catalogs {
        let declaration = catalog.descriptor();
        assert_eq!(declaration.admission, RecipeAdmission::Unqualified);
        assert_eq!(declaration.purpose, RecipePurpose::Baseline);
        assert_eq!(declaration.subjects, [RecipeSubject::Database]);
        assert_eq!(declaration.budget.max_queries, 13, "{}", catalog.id);
        assert_eq!(catalog.editions, [2, 3, 4, 5, 8]);
        let RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset)) = catalog.selector else { panic!() };
        let caller = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(dataset),
            budget: CollectionBudget { max_queries: 12, statement_timeout_ms: 100, ..CollectionBudget::default() },
        };
        let selected = catalog.bounded_request(&caller);
        assert_eq!(selected.budget, caller.budget, "a source declaration cannot replace a stricter caller");
    }
}

#[test]
fn catalog_baseline_purpose_does_not_reclassify_any_existing_focused_or_source_read_recipe() {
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
        assert_eq!(recipe.purpose, RecipePurpose::Investigation, "{}", recipe.id);
        let builtin = crate::builtin_safety::BUILTIN_SAFETY_IDS.contains(&recipe.id.as_str());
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
    assert_eq!(instance.admission, RecipeAdmission::Unqualified);
    assert_eq!(instance.budget, original.budget);
    assert_eq!(instance.budget.max_queries, 8);
    assert_eq!(instance.budget.max_snapshot_rows, 500);
    let request = CollectionRequest {
        subject: subject(RecipeSubject::Shared(SharedResourceKind::Instance)),
        selection: CollectionSelection::plain_activity(),
        budget: instance.budget.clone(),
    };
    assert!(instance.accepts(&request));
    assert!(!original.accepts(&request));
    assert_eq!(REGISTRATIONS.iter().filter(|recipe| recipe.accepts(&request)).count(), 1);
    let registration = REGISTRATIONS.iter().find(|recipe| recipe.id == instance.id).unwrap();
    assert_eq!(registration.editions, crate::instance::SUPPORTED_EDITIONS);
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
    assert_eq!(instance.budget.max_queries, 8);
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
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters)),
            budget: CollectionBudget::default(),
        };
        assert_eq!(REGISTRATIONS.iter().filter(|recipe| recipe.accepts(&request)).count(), 1);
    }
    let registration = REGISTRATIONS.iter().find(|recipe| recipe.id == instance.id).unwrap();
    assert_eq!(registration.editions, crate::instance::SUPPORTED_EDITIONS);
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
    assert_eq!(REGISTRATIONS.iter().filter(|recipe| recipe.accepts(&request)).count(), 1);
    assert!(!catalog.iter().any(|recipe| recipe.id == "mssql.managed-instance-settings"));
    let source =
        open(Arc::new(Pool::new(tiberius::Config::new(), None)), &request, "unopened.invalid".into(), 1433).unwrap();
    assert_eq!(source.query_count(), 0);
}
