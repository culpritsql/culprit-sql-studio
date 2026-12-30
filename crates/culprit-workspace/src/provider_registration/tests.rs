use super::*;
use crate::{NewConnection, Workspace};
use culprit_core::telemetry::*;
use culprit_model::error::{Error, Result};
use culprit_model::{AuthKind, EngineId, error::ErrorCode};
#[cfg(test)]
use culprit_portable_roster::engine_ids;
use culprit_protocol::CollectionBudget;
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::RecipeSubject;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

mod qualification;

fn recipe(id: &str) -> RecipeDescriptor {
    RecipeDescriptor {
        id: id.into(),
        version: 1,
        late_by_seconds: 0,
        purpose: RecipePurpose::Baseline,
        selector: RecipeSelector::Collection(TelemetryCollection::Activity),
        subjects: vec![RecipeSubject::Database],
        budget: CollectionBudget::default(),
        admission: RecipeAdmission::Unqualified,
        keeps_seconds: None,
        uses: None,
    }
}
fn registration(
    engine: EngineId,
    calls: Arc<AtomicUsize>,
    recipes: Vec<RecipeDescriptor>,
) -> Result<ProviderRegistration> {
    ProviderRegistration::new(
        engine,
        Arc::new(move |_, _context| {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(Error::internal("selected provider factory reached"))
        }),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        recipes,
    )
}
fn saved(workspace: &Workspace, engine: EngineId) {
    workspace
        .connections()
        .add(NewConnection {
            name: "metadata".into(),
            input: "postgres://reader@fixture.invalid/shop".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let mut stored = workspace.store.get("metadata").unwrap();
    stored.engine = engine;
    workspace.store.put("metadata", stored).unwrap();
}

#[test]
fn runtime_registration_and_replacement_never_inherit_builtin_catalogs_for_any_engine() {
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    for owner in roster.engines() {
        let engine = owner.id();
        let directory = tempfile::tempdir().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let declared = recipe("external.baseline");
        let workspace = Workspace::open_in(directory.path(), Arc::clone(&roster))
            .with_provider(engine.clone(), registration(engine.clone(), calls.clone(), vec![declared.clone()]).unwrap())
            .unwrap();
        saved(&workspace, engine.clone());
        let mut listed = workspace.connections().telemetry_recipes("metadata").unwrap();
        assert_eq!(listed, vec![declared.clone()]);
        listed[0].id = "caller-modified".into();
        assert_eq!(workspace.connections().telemetry_recipes("metadata").unwrap(), vec![declared]);
        let duplicate = workspace
            .with_provider(engine.clone(), registration(engine.clone(), calls.clone(), Vec::new()).unwrap())
            .err()
            .expect("second provider registration for the same engine must be refused");
        assert_eq!(duplicate.code, ErrorCode::InvalidInput);

        let empty_dir = tempfile::tempdir().unwrap();
        let empty_workspace = Workspace::open_in(empty_dir.path(), Arc::clone(&roster))
            .with_provider(engine.clone(), registration(engine.clone(), calls.clone(), Vec::new()).unwrap())
            .unwrap();
        saved(&empty_workspace, engine.clone());
        assert!(
            empty_workspace.connections().telemetry_recipes("metadata").unwrap().is_empty(),
            "{engine:?}: empty registration is undeclared, not built-in fallback"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn metadata_and_native_construction_select_the_same_bound_registration() {
    let directory = tempfile::tempdir().unwrap();
    let first = Arc::new(AtomicUsize::new(0));
    let second = Arc::new(AtomicUsize::new(0));
    let workspace =
        Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_provider(
                engine_ids::POSTGRES,
                registration(engine_ids::POSTGRES, first.clone(), vec![recipe("external.first")]).unwrap(),
            )
            .unwrap();
    saved(&workspace, engine_ids::POSTGRES);
    assert_eq!(workspace.connections().telemetry_recipes("metadata").unwrap()[0].id, "external.first");
    assert_eq!((first.load(Ordering::SeqCst), second.load(Ordering::SeqCst)), (0, 0));
    let error = workspace.connections().provider("metadata").await.err().unwrap();
    assert_eq!(error.message, "selected provider factory reached");
    assert_eq!((first.load(Ordering::SeqCst), second.load(Ordering::SeqCst)), (1, 0));

    let duplicate = workspace
        .with_provider(
            engine_ids::POSTGRES,
            registration(engine_ids::POSTGRES, second.clone(), vec![recipe("external.second")]).unwrap(),
        )
        .err()
        .expect("duplicate provider registration for POSTGRES must be refused");
    assert_eq!(duplicate.code, ErrorCode::InvalidInput);
    assert_eq!(second.load(Ordering::SeqCst), 0);
}

#[test]
fn invalid_catalogs_and_missing_routes_fail_without_native_factory_calls() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut invalid = recipe("external.invalid");
    invalid.version = 0;
    for recipes in [vec![invalid], vec![recipe("external.duplicate"), recipe("external.duplicate")]] {
        let error = registration(engine_ids::POSTGRES, calls.clone(), recipes).err().unwrap();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.message, culprit_model::t!("engine.registry.invalid_recipes"));
    }
    let directory = tempfile::tempdir().unwrap();
    let workspace =
        Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_provider(engine_ids::POSTGRES, registration(engine_ids::POSTGRES, calls.clone(), vec![]).unwrap())
            .unwrap();
    assert_eq!(workspace.connections().telemetry_recipes("missing").unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// The own numbers of a database and those of its server have the same selector.
#[cfg(feature = "collector")]
#[test]
fn a_database_and_its_server_can_share_a_selector_and_two_reads_of_one_of_them_cannot() {
    let selector = RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational));
    let declared = |change: fn(&mut RecipeDescriptor)| {
        let mut declaration = culprit_provider_roster::postgres::declaration();
        declaration.recipes.retain(|read| read.is_approved_baseline() && read.selector == selector);
        assert_eq!(declaration.recipes.len(), 2);
        declaration.recipes.iter_mut().for_each(change);
        ProviderRegistration::declared(declaration)
    };
    assert!(declared(|_| {}).unwrap().supports_profile_source(&selector));
    let twice = declared(|read| read.subjects = vec![RecipeSubject::Database]).err().unwrap();
    assert_eq!(twice.message, culprit_model::t!("engine.registry.invalid_recipes"));
}

#[tokio::test]
async fn a_registration_cannot_open_another_owner_in_its_slot() {
    struct WrongOwner(culprit_model::Engine);

    #[async_trait::async_trait]
    impl crate::ScanSource for WrongOwner {
        fn engine(&self) -> culprit_model::Engine {
            self.0
        }
        fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
            culprit_protocol::SourceShutdown::Quiescent
        }
        async fn probe(&self) -> Result<culprit_model::ServerInfo> {
            panic!("foreign provider was opened")
        }
        async fn acquire(
            &self,
            _: &str,
            _: &culprit_model::snapshot_options::SnapshotOptions,
        ) -> Result<culprit_core::SnapshotAcquisition> {
            panic!("foreign provider was opened")
        }
    }

    impl crate::ProviderReads for WrongOwner {}

    #[async_trait::async_trait]
    impl crate::QuerySession for WrongOwner {
        async fn explain(
            &self,
            _: &str,
            _: culprit_model::interactive::ExplainMode,
        ) -> Result<culprit_portable_roster::BuiltinPlan> {
            panic!("foreign provider was opened")
        }
        async fn live(&self) -> Result<culprit_core::LiveState> {
            panic!("foreign provider was opened")
        }
        async fn run(&self, _: &str, _: usize) -> Result<culprit_model::interactive::ResultSet> {
            panic!("foreign provider was opened")
        }
    }

    impl Provider for WrongOwner {}

    let tmp = tempfile::tempdir().unwrap();
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let other = roster.require(&engine_ids::MYSQL).unwrap();
    let registration = ProviderRegistration::new(
        engine_ids::POSTGRES,
        Arc::new(move |_, _| Ok(Box::new(WrongOwner(other)))),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        vec![],
    )
    .unwrap();
    let workspace = Workspace::open_in(tmp.path(), roster).with_provider(engine_ids::POSTGRES, registration).unwrap();
    saved(&workspace, engine_ids::POSTGRES);
    let connections = workspace.connections();
    let error = connections
        .observed_provider_at_route_in(&connections.saved_route("metadata").unwrap(), workspace.roster())
        .await
        .err()
        .expect("owner mismatch");
    assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
    assert!(!workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[test]
fn a_request_gets_the_rights_of_the_read_that_answers_it() {
    const RIGHTS: &[DeclaredRight] = &[DeclaredRight::everywhere("pg_read_all_stats")];
    let operational = TelemetryCollection::Snapshot(SnapshotDataset::Operational);
    let recipes = vec![
        recipe("open"),
        RecipeDescriptor { selector: RecipeSelector::Collection(operational), ..recipe("closed") },
    ];
    let silent = registration(engine_ids::POSTGRES, Arc::default(), recipes).unwrap();
    let declared = silent.clone().with_rights(|recipe| if recipe == "closed" { RIGHTS } else { &[] });
    let asked = |dataset| CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(dataset),
        budget: CollectionBudget::default(),
    };
    assert_eq!(declared.rights_for(&asked(SnapshotDataset::Operational)), RIGHTS);
    assert!(declared.rights_for(&asked(SnapshotDataset::Settings)).is_empty(), "no registered read answers it");
    assert!(silent.rights_for(&asked(SnapshotDataset::Operational)).is_empty(), "nobody declared a right");
}

/// A lost list would show only when a server refuses a read, and then the person isn't told what to grant.
#[cfg(feature = "default")]
#[test]
fn every_installed_engine_with_a_login_hands_on_the_rights_that_it_declares() {
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let registration = crate::registry::registration(owner.id()).unwrap();
        let named = registration.recipes.iter().filter(|recipe| !(registration.rights)(&recipe.id).is_empty()).count();
        let is_file = owner.spec().connection.connect.file.is_some();
        assert_eq!(named == 0, is_file, "{:?} names a right for {named} reads", owner.id());
    }
}
