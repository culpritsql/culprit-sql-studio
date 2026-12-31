use super::*;
use crate::mysql::captures::{
    conflict_losers_tests::conflict_losers_question, member_log_tests::member_log_question, own_proof,
    replica_writers_tests::replica_writers_question,
};
use culprit_core::telemetry::SnapshotInput;
use culprit_core::telemetry::*;
use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_model::{EngineId, error::ErrorCode};
use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset as MysqlDataset, reads::Flavor, reads::capture::recipes::DECLARED,
    source_question::MysqlQuestion,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::{RecipeSubject, recipe_catalog_is_valid};
use culprit_protocol::source_read::AsksAboutRequest;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, MAX_BLOCKING_PARTICIPANTS, NativeRecordIdentity, SourcePartition,
    SourceShutdown, connection::ConnectionSpec,
};

fn guarded(recipe: &RecipeDescriptor) -> bool {
    DECLARED.iter().any(|read| read.id == recipe.id && read.is_guarded())
}

fn declarations() -> Vec<RecipeDescriptor> {
    super::recipe_catalog()
}

fn provider() -> MysqlBinding {
    MysqlBinding::open(
        &ConnectionSpec {
            engine: Some(engine_ids::MYSQL),
            host: "127.0.0.1".into(),
            port: Some(1),
            database: Some("shop".into()),
            user: Some("unused".into()),
            password: Some("unused".into()),
            ..Default::default()
        },
        culprit_portable_roster::builtin_roster().require(&engine_ids::MYSQL).unwrap(),
        crate::ProviderReadContext::unobserved(),
    )
    .unwrap()
}
fn resource(kind: SharedResourceKind, engine: EngineId) -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine,
        kind,
        namespace: NativeIdentity::new("native-namespace"),
        native: NativeIdentity::new("native-resource"),
    }
}
/// The saved question about a request that waits for the definition of a table.
fn metadata_lock_question() -> CollectionSelection {
    serde_json::from_str(include_str!("../../../../../fixtures/retained/mysql_metadata_lock_question.json")).unwrap()
}
fn original_focus() -> ActivityRequestFocus {
    let CollectionSelection::SourceRead { focus, .. } = metadata_lock_question() else { unreachable!() };
    focus.asked_request().unwrap().clone()
}
/// A dataset that only another engine has.
fn foreign_dataset(name: &str) -> SnapshotDataset {
    serde_json::from_value(serde_json::json!({ "mssql": name })).unwrap()
}

fn request(recipe: &RecipeDescriptor) -> CollectionRequest {
    if recipe.selector == SourceReadQuestion::Mysql(MysqlQuestion::GroupMemberLog).selector() {
        return CollectionRequest { budget: CollectionBudget::default(), ..member_log_question() };
    }
    if recipe.selector == SourceReadQuestion::Mysql(MysqlQuestion::ConflictLosers).selector() {
        return CollectionRequest { budget: CollectionBudget::default(), ..conflict_losers_question(Flavor::Mysql) };
    }
    if recipe.selector == SourceReadQuestion::Mysql(MysqlQuestion::ReplicaWriters).selector() {
        return CollectionRequest { budget: CollectionBudget::default(), ..replica_writers_question() };
    }
    let selection = match &recipe.selector {
        RecipeSelector::Focused(FocusedRecipeKind::Blocking) => CollectionSelection::focused_blocking(original_focus()),
        RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork) => {
            CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, original_focus())
        }
        RecipeSelector::Source { .. } => metadata_lock_question(),
        RecipeSelector::Collection(TelemetryCollection::Activity) => CollectionSelection::plain_activity(),
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory) => CollectionSelection::DeadlockHistory {
            from: "2020-01-01T00:00:00Z".into(),
            until: "2020-01-01T01:00:00Z".into(),
            after: None,
        },
        RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset)) => {
            CollectionSelection::plain_snapshot(*dataset)
        }
        _ => panic!("the catalog contains an unimplemented acquisition"),
    };
    CollectionRequest {
        subject: match recipe.subjects.as_slice() {
            [RecipeSubject::Database] => CollectionSubject::Database,
            [RecipeSubject::Shared(kind)] => CollectionSubject::Shared { resource: resource(*kind, engine_ids::MYSQL) },
            _ => panic!("unexpected recipe subject"),
        },
        selection,
        budget: CollectionBudget::default(),
    }
}

#[tokio::test]
async fn every_static_declaration_selects_one_real_native_constructor_without_opening_a_session() {
    let declarations = declarations();
    assert_eq!(declarations.len(), DECLARED.len());
    assert!(recipe_catalog_is_valid(&declarations));
    let provider = provider();
    for descriptor in &declarations {
        let request = request(descriptor);
        request.validate().unwrap_or_else(|error| panic!("{}: {error}", descriptor.id));
        assert!(descriptor.accepts(&request));
        assert_eq!(matches!(descriptor.admission, RecipeAdmission::BuiltinSafety(_)), guarded(descriptor));
        assert_eq!(declarations.iter().filter(|candidate| candidate.accepts(&request)).count(), 1);
        let mut source = provider.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
        assert_eq!(source.query_count(), 0, "{}", descriptor.id);
        assert!(source.read_metrics().is_none_or(|metrics| metrics.active_tasks == 0));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.query_count(), 0);
    }
}

#[test]
fn the_native_reader_only_accepts_the_request_selected_by_its_registered_recipe() {
    let recipes = declarations();
    for recipe in &recipes {
        let request = request(recipe);
        for read in DECLARED {
            assert_eq!(
                read.kind.capture_selection(&request, own_proof).is_ok(),
                read.id == recipe.id,
                "reader {} for request {}",
                read.id,
                recipe.id,
            );
        }
    }
}

#[test]
fn each_recipe_has_the_version_of_its_row_without_qualifying_cost() {
    let declarations = declarations();
    let operational = declarations.iter().find(|recipe| recipe.id == "mysql.operational").unwrap();
    assert_eq!(
        operational.selector,
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational))
    );
    assert!(
        declarations
            .iter()
            .zip(DECLARED)
            .all(|(recipe, read)| (&*recipe.id, recipe.version) == (read.id, read.version))
    );
    assert!(
        declarations
            .iter()
            .filter(|recipe| !guarded(recipe))
            .all(|recipe| recipe.admission == RecipeAdmission::Unqualified)
    );
}

#[test]
fn baseline_and_investigation_meaning_is_explicit_without_qualifying_native_cost() {
    let declarations = declarations();
    for id in [
        "mysql.activity",
        "mysql.statement-counters",
        "mysql.operational",
        "mysql.native-failures",
        "mysql.group-replication",
        "mysql.tables",
        "mysql.indexes",
        "mysql.sequences",
        "mariadb.galera",
        "mariadb.thread-pool",
    ] {
        assert_eq!(declarations.iter().find(|recipe| recipe.id == id).unwrap().purpose, RecipePurpose::Baseline);
    }
    for id in [
        "mysql.blocking",
        "mysql.metadata-lock-context",
        "mysql.session-memory",
        "mysql.runtime-distributions",
        "mysql.statement-definitions",
        "mysql.current-request-work",
    ] {
        assert_eq!(declarations.iter().find(|recipe| recipe.id == id).unwrap().purpose, RecipePurpose::Investigation);
    }
    assert!(
        declarations
            .iter()
            .filter(|recipe| !guarded(recipe))
            .all(|recipe| recipe.admission == RecipeAdmission::Unqualified)
    );
    assert!(declarations.iter().all(|recipe| !matches!(
        recipe.selector,
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(_))
            | RecipeSelector::Collection(TelemetryCollection::Diagnostics | TelemetryCollection::DerivedDiagnosis)
    )));
}

#[test]
fn profiles_reuse_native_caps_and_preserve_every_stricter_caller_dimension() {
    let strict = CollectionBudget {
        page_rows: 1,
        max_snapshot_rows: 1,
        page_bytes: 1024,
        total_bytes: 2048,
        max_sql_bytes: 1024,
        max_plan_bytes: 1024,
        max_pages: 1,
        max_queries: 1,
        statement_timeout_ms: 1,
        total_timeout_ms: 1,
    };
    strict.validate().unwrap();
    for registration in declarations() {
        let mut request = request(&registration);
        request.budget = CollectionBudget::upper_limits();
        assert_eq!(request.budget.intersection(&registration.budget), registration.budget);
        request.budget = strict.clone();
        assert_eq!(request.budget.intersection(&registration.budget), strict, "{}", registration.id);
    }
    let activity = declarations().into_iter().find(|recipe| recipe.id == "mysql.activity").unwrap();
    // A poll sends 16, and up to 19 where the first answers lack something. Only if somebody waits, 1 more asks for whom
    // about tables and 4 more about rows. If a request has run for long, 2 at most ask whether it waits for its client.
    assert_eq!(activity.budget.max_queries, 26);
    assert_eq!(activity.budget.max_snapshot_rows, culprit_protocol::activity::MOST_SESSIONS);
    assert_eq!((activity.budget.statement_timeout_ms, activity.budget.total_timeout_ms), (1000, 5000));
    let blocking = declarations().into_iter().find(|recipe| recipe.id == "mysql.blocking").unwrap();
    assert_eq!(blocking.selector, RecipeSelector::Focused(FocusedRecipeKind::Blocking));
    // A question takes 32, and 1 more for the row of a transaction without a session. Only if whoever is in front waits for
    // such a lock too, 4 more find the head of the queue, and 8 more ask who has the lock of a `GET_LOCK()` that the server
    // doesn't list.
    assert_eq!((blocking.budget.max_queries, blocking.budget.max_snapshot_rows), (45, MAX_BLOCKING_PARTICIPANTS));
    assert_eq!((blocking.budget.statement_timeout_ms, blocking.budget.total_timeout_ms), (1000, 5000));
    let metadata = declarations().into_iter().find(|recipe| recipe.id == "mysql.metadata-lock-context").unwrap();
    assert_eq!(metadata.selector, SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext).selector());
    assert!(matches!(metadata.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!((metadata.budget.max_queries, metadata.budget.max_snapshot_rows), (49, MAX_BLOCKING_PARTICIPANTS));
    assert_eq!((metadata.budget.statement_timeout_ms, metadata.budget.total_timeout_ms), (1000, 5000));
    let distribution = declarations().into_iter().find(|recipe| recipe.id == "mysql.runtime-distributions").unwrap();
    assert_eq!((distribution.budget.max_queries, distribution.budget.total_timeout_ms), (24, 10_000));
    let log = declarations().into_iter().find(|recipe| recipe.id == "mysql.group-member-log").unwrap();
    assert!(matches!(log.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!((log.budget.max_queries, log.budget.max_snapshot_rows), (24, 16));
    assert_eq!((log.budget.statement_timeout_ms, log.budget.total_timeout_ms), (1000, 5000));
    let losers = declarations().into_iter().find(|recipe| recipe.id == "mysql.conflict-losers").unwrap();
    assert_eq!((losers.budget.max_queries, losers.budget.max_snapshot_rows), (18, 8));
    assert_eq!((losers.budget.statement_timeout_ms, losers.budget.total_timeout_ms), (1000, 5000));
    let writers = declarations().into_iter().find(|recipe| recipe.id == "mysql.replica-writers").unwrap();
    assert_eq!((writers.budget.max_queries, writers.budget.max_snapshot_rows), (20, 8));
    assert_eq!((writers.budget.statement_timeout_ms, writers.budget.total_timeout_ms), (1000, 5000));
    let group = declarations().into_iter().find(|recipe| recipe.id == "mysql.group-replication").unwrap();
    assert!(matches!(group.admission, RecipeAdmission::BuiltinSafety(_)));
    assert_eq!((group.budget.max_queries, group.budget.max_snapshot_rows), (23, 256));
    assert_eq!((group.budget.statement_timeout_ms, group.budget.total_timeout_ms), (1000, 5000));
    let current = declarations().into_iter().find(|recipe| recipe.id == "mysql.current-request-work").unwrap();
    assert_eq!(current.selector, RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork));
    assert_eq!((current.budget.max_queries, current.budget.max_snapshot_rows), (24, 1));
    assert_eq!((current.budget.statement_timeout_ms, current.budget.total_timeout_ms), (1000, 5000));
}

#[test]
fn a_read_that_only_an_operator_schedules_keeps_a_larger_budget() {
    let defaults = CollectionBudget::default();
    let larger = CollectionBudget {
        max_snapshot_rows: defaults.max_snapshot_rows + 1,
        max_queries: defaults.max_queries + 1,
        total_timeout_ms: defaults.total_timeout_ms + 1,
        max_sql_bytes: defaults.max_sql_bytes + 1,
        ..defaults
    };
    larger.validate().unwrap();
    for id in ["mysql.cleanup", "mysql.statement-definitions"] {
        let registration = declarations().into_iter().find(|recipe| recipe.id == id).unwrap();
        let mut request = request(&registration);
        request.budget = larger.clone();
        assert_eq!(request.budget.intersection(&registration.budget), larger, "{id}");
    }
}

#[test]
fn shared_native_sources_never_fall_through_to_database_or_other_resource_routes() {
    let declarations = declarations();
    for registration in &declarations {
        let original = request(registration);
        let mut wrong = original.clone();
        wrong.subject = match original.subject {
            CollectionSubject::Database => {
                CollectionSubject::Shared { resource: resource(SharedResourceKind::Instance, engine_ids::MYSQL) }
            }
            CollectionSubject::Shared { .. } => CollectionSubject::Database,
            CollectionSubject::ConfiguredConnection { .. } => {
                panic!("provider catalog cannot declare collector control")
            }
        };
        assert!(!registration.accepts(&wrong));
        assert!(provider().telemetry_source(TelemetryRequest::Ordinary(&wrong)).is_err(), "{}", registration.id);
    }
    let registration = declarations.iter().find(|recipe| recipe.id == "mysql.native-failures").unwrap();
    for shared in [
        resource(SharedResourceKind::Pool, engine_ids::MYSQL),
        resource(SharedResourceKind::Instance, engine_ids::POSTGRES),
    ] {
        let mut wrong = request(registration);
        wrong.subject = CollectionSubject::Shared { resource: shared };
        assert!(provider().telemetry_source(TelemetryRequest::Ordinary(&wrong)).is_err());
    }
}

#[test]
fn unsupported_native_selections_are_explicit_and_never_construct_a_fallback() {
    for selection in [
        CollectionSelection::QueryHistory { from: "2020-01-01T00:00:00Z".into(), until: "2020-01-01T01:00:00Z".into() },
        CollectionSelection::ResourceHistory {
            from: "2020-01-01T00:00:00Z".into(),
            until: "2020-01-01T01:00:00Z".into(),
        },
        CollectionSelection::plain_snapshot(foreign_dataset("page-wait-targets")),
        CollectionSelection::plain_snapshot(foreign_dataset("memory-failures")),
        CollectionSelection::plain_snapshot(foreign_dataset("plan-cache-summary")),
        CollectionSelection::plain_snapshot(foreign_dataset("task-space")),
    ] {
        let request = CollectionRequest { subject: CollectionSubject::Database, selection, budget: Default::default() };
        request.validate().unwrap();
        assert!(declarations().iter().all(|recipe| !recipe.accepts(&request)));
        let error = provider().telemetry_source(TelemetryRequest::Ordinary(&request)).err().unwrap();
        assert_eq!(error.code, ErrorCode::Unsupported);
    }
}

#[test]
fn current_request_work_is_never_admitted_as_an_unfocused_periodic_snapshot() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::CurrentRequestWork),
        budget: CollectionBudget::default(),
    };
    assert!(request.validate().is_err());
    assert!(declarations().iter().all(|recipe| !recipe.accepts(&request)));
    assert!(provider().telemetry_source(TelemetryRequest::Ordinary(&request)).is_err());
}

#[test]
fn current_request_work_requires_its_database_subject_and_exact_source_statement_token() {
    let registration = declarations().into_iter().find(|recipe| recipe.id == "mysql.current-request-work").unwrap();
    let valid = request(&registration);
    valid.validate().unwrap();
    for wrong in [
        {
            let mut request = valid.clone();
            request.subject =
                CollectionSubject::Shared { resource: resource(SharedResourceKind::Instance, engine_ids::MYSQL) };
            request
        },
        {
            let mut request = valid.clone();
            let CollectionSelection::Snapshot {
                input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), .. }),
                ..
            } = &mut request.selection
            else {
                panic!()
            };
            focus.statement_identity = Some(NativeIdentity::new("same-query-hash"));
            request
        },
        {
            let mut request = valid.clone();
            let CollectionSelection::Snapshot {
                input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), .. }),
                ..
            } = &mut request.selection
            else {
                panic!()
            };
            focus.partition = SourcePartition::Target;
            focus.target = culprit_model::identity::DatabaseIdentity::server(
                engine_ids::POSTGRES,
                "db",
                "fixture.invalid",
                5432,
                None,
            )
            .into();
            focus.original.session_context = None;
            focus.original.key.session.generation = "2020-01-01T11:55:00.000000Z".into();
            focus.parent.native_key = NativeRecordIdentity::Activity(focus.original.key.clone());
            assert!(focus.is_valid(), "a structurally valid other-engine focus is not a MySQL event selector");
            request
        },
    ] {
        assert!(wrong.validate().is_err());
        assert!(
            provider().telemetry_source(TelemetryRequest::Ordinary(&wrong)).is_err(),
            "invalid selection cannot construct a native reader"
        );
    }
}

#[test]
fn galera_is_an_approved_baseline_of_an_instance_with_one_original_point() {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == "mariadb.galera").unwrap();
    assert!(recipe.is_approved_baseline());
    assert_eq!(recipe.subjects, [RecipeSubject::Shared(SharedResourceKind::Instance)]);
    assert_eq!((recipe.budget.max_queries, recipe.budget.max_snapshot_rows), (17, 1));
    for wrong in [
        resource(SharedResourceKind::Pool, engine_ids::MYSQL),
        resource(SharedResourceKind::Instance, engine_ids::POSTGRES),
    ] {
        let request = CollectionRequest {
            subject: CollectionSubject::Shared { resource: wrong },
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mysql(
                MysqlDataset::Galera,
            ))),
            budget: recipe.budget.clone(),
        };
        assert!(provider().telemetry_source(TelemetryRequest::Ordinary(&request)).is_err());
    }
}

#[test]
fn exact_source_policies_preserve_unknown_cost_and_refuse_foreign_or_wider_authority() {
    let recipes = declarations();
    let selected = recipes
        .iter()
        .filter(|recipe| matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)))
        .collect::<Vec<_>>();
    assert_eq!(selected.len(), DECLARED.iter().filter(|read| read.is_guarded()).count());
    for recipe in selected {
        assert!(guarded(recipe), "{}", recipe.id);
        let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else { panic!() };
        assert!(verify_builtin_safety(policy).unwrap());
        let mut changed = policy.as_ref().clone();
        changed.templates_sha256 = culprit_model::plan::digest(b"foreign-reader");
        assert!(!verify_builtin_safety(&changed).unwrap());
        changed = policy.as_ref().clone();
        changed.budget.max_queries += 1;
        assert!(!verify_builtin_safety(&changed).unwrap());
    }
    assert!(
        recipes
            .iter()
            .filter(|recipe| !guarded(recipe))
            .all(|recipe| matches!(recipe.admission, RecipeAdmission::Unqualified))
    );
}

#[test]
fn guarded_settings_is_a_baseline_without_enabling_statement_definitions() {
    let recipes = declarations();
    assert!(matches!(
        &recipes.iter().find(|recipe| recipe.id == "mysql.settings").unwrap().admission,
        RecipeAdmission::BuiltinSafety(policy) if verify_builtin_safety(policy).unwrap()
    ));
    let approved = recipes.iter().filter(|recipe| recipe.is_approved_baseline());
    assert_eq!(
        approved.map(|recipe| recipe.selector.clone()).collect::<Vec<_>>(),
        vec![
            RecipeSelector::Collection(TelemetryCollection::Activity),
            RecipeSelector::Collection(TelemetryCollection::DeadlockHistory),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::StatementCounters)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Replication)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mysql(
                MysqlDataset::GroupReplication,
            )))),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mysql(
                MysqlDataset::Galera,
            )))),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mysql(
                MysqlDataset::ThreadPool,
            )))),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Tables)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Indexes)),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Sequences)),
        ]
    );
}

#[test]
fn each_guarded_recipe_verifies_only_its_own_compiled_statements_and_driver() {
    use crate::mysql::captures::mysql_read_catalog;
    let catalog = declarations();
    let changed = mysql_read_catalog(component_version(), |declaration| {
        if declaration.id == "mysql.activity" {
            return Ok(culprit_protocol::declared_read_fingerprint(&[("driver", "changed")], &[], ["changed query"]));
        }
        compiled_read_signature(declaration)
    });
    let missing =
        mysql_read_catalog(component_version(), |_| Err(culprit_protocol::CollectionStop::InvalidPage.error()));
    let malformed = mysql_read_catalog(component_version(), |declaration| {
        if declaration.id == "mysql.activity" {
            return Ok("invalid".into());
        }
        compiled_read_signature(declaration)
    });
    let mut signatures = std::collections::BTreeSet::new();
    for recipe in &catalog {
        if let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission {
            assert!(signatures.insert(&policy.templates_sha256));
            assert!(policy.is_registered_in(&catalog));
            assert_eq!(policy.is_registered_in(&changed), recipe.id != "mysql.activity");
            assert!(!policy.is_registered_in(&missing));
            assert_eq!(policy.is_registered_in(&malformed), recipe.id != "mysql.activity");
        } else {
            assert!(!guarded(recipe));
        }
    }
    assert_eq!(signatures.len(), DECLARED.iter().filter(|read| read.is_guarded()).count());
    assert!(missing.iter().all(|recipe| matches!(recipe.admission, RecipeAdmission::Unqualified)));
    assert!(
        malformed
            .iter()
            .any(|recipe| recipe.id == "mysql.activity" && matches!(recipe.admission, RecipeAdmission::Unqualified))
    );
}
