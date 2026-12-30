use super::{
    CollectionRequest, CollectionSubject, FocusedRecipeKind, RecipeAdmission, RecipeDescriptor, RecipeSelector,
    TelemetryCollection,
};
use crate::telemetry::NativeDataset;
use crate::telemetry::{CollectionSelection, SnapshotDataset};
use culprit_model::identity::SharedResourceKind;
use culprit_model::{NativeIdentity, SharedResourceIdentity};
use culprit_mssql::dataset::MssqlDataset;
use culprit_protocol::CollectionBudget;
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::{MAX_TELEMETRY_RECIPES, RecipeSubject, recipe_catalog_is_valid};

fn descriptor() -> RecipeDescriptor {
    RecipeDescriptor {
        id: "source.baseline".into(),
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

#[test]
fn registration_describes_actual_selection_scope_and_unqualified_cost_independently() {
    let descriptor = descriptor();
    let mut request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    assert!(descriptor.is_valid());
    assert!(descriptor.accepts(&request));
    request.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
        MssqlDataset::PageWaitTargets,
    )));
    assert!(!descriptor.accepts(&request));
    assert_eq!(descriptor.admission, RecipeAdmission::Unqualified);
    request.selection = CollectionSelection::plain_activity();
    request.subject = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native"),
            native: NativeIdentity::new("instance"),
        },
    };
    assert!(!descriptor.accepts(&request));
}

#[test]
fn the_schedule_never_reads_from_a_database_what_only_a_question_may_ask_it() {
    let instance = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native"),
            native: NativeIdentity::new("instance"),
        },
    };
    let scheduled = |subjects: &[RecipeSubject], purpose| {
        let recipe = RecipeDescriptor { subjects: subjects.to_vec(), purpose, ..descriptor() };
        [&CollectionSubject::Database, &instance].map(|target| recipe.is_scheduled_for(target))
    };
    const SERVER: RecipeSubject = RecipeSubject::Shared(SharedResourceKind::Instance);
    assert_eq!(scheduled(&[RecipeSubject::Database], RecipePurpose::Baseline), [true, false]);
    assert_eq!(scheduled(&[SERVER], RecipePurpose::Baseline), [false, true]);
    assert_eq!(scheduled(&[RecipeSubject::Database, SERVER], RecipePurpose::Baseline), [true, true]);
    assert_eq!(scheduled(&[RecipeSubject::DatabaseWhenAsked, SERVER], RecipePurpose::Baseline), [false, true]);
    assert_eq!(scheduled(&[SERVER], RecipePurpose::Investigation), [false, false]);
    let when_asked = RecipeDescriptor { subjects: vec![RecipeSubject::DatabaseWhenAsked, SERVER], ..descriptor() };
    let from_a_database = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    assert!(when_asked.accepts(&from_a_database));
    let twice = [RecipeSubject::Database, RecipeSubject::DatabaseWhenAsked].to_vec();
    assert!(!RecipeDescriptor { subjects: twice, ..descriptor() }.is_valid(), "one of them says the opposite");
    let mut database = descriptor();
    database.id = "source.database".into();
    assert!(!recipe_catalog_is_valid(&[when_asked, database]), "a question of a database would have two answers");
}

#[test]
fn invalid_or_ambiguous_recipe_declarations_cannot_authorize_policy_work() {
    for field in ["id", "version", "subjects", "duplicate-subject", "budget"] {
        let mut descriptor = descriptor();
        match field {
            "id" => descriptor.id.clear(),
            "version" => descriptor.version = 0,
            "subjects" => descriptor.subjects.clear(),
            "duplicate-subject" => descriptor.subjects.push(RecipeSubject::Database),
            _ => descriptor.budget.max_queries = 0,
        }
        assert!(!descriptor.is_valid(), "{field}");
    }
}

#[test]
fn catalogs_accept_undeclared_support_and_distinct_native_subjects_without_inventing_availability() {
    assert!(recipe_catalog_is_valid::<RecipeSelector>(&[]));
    let database = descriptor();
    let mut instance = descriptor();
    instance.id = "source.instance-baseline".into();
    instance.subjects = vec![RecipeSubject::Shared(SharedResourceKind::Instance)];
    assert!(recipe_catalog_is_valid(&[database, instance]));
}

#[test]
fn catalog_ids_and_selector_subject_ownership_must_be_unambiguous() {
    let first = descriptor();
    let mut duplicate_id = descriptor();
    duplicate_id.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWait,
    ));
    assert!(!recipe_catalog_is_valid(&[first.clone(), duplicate_id]));
    let mut overlap = descriptor();
    overlap.id = "source.another-baseline".into();
    overlap.subjects.push(RecipeSubject::Shared(SharedResourceKind::Instance));
    assert!(!recipe_catalog_is_valid(&[first.clone(), overlap]));
    let mut invalid = first.clone();
    invalid.budget.total_timeout_ms = 0;
    assert!(!recipe_catalog_is_valid(&[invalid]));
    let oversized = (0..=MAX_TELEMETRY_RECIPES)
        .map(|index| {
            let mut recipe = first.clone();
            recipe.id = format!("source.recipe-{index}");
            recipe
        })
        .collect::<Vec<_>>();
    assert!(!recipe_catalog_is_valid(&oversized));
}

#[test]
fn a_native_provider_catalog_cannot_claim_the_collectors_derived_diagnostic_source() {
    for collection in [TelemetryCollection::Diagnostics, TelemetryCollection::DerivedDiagnosis] {
        let mut derived = descriptor();
        derived.selector = RecipeSelector::Collection(collection);
        assert!(derived.is_valid(), "the descriptor is well formed, but its ownership is not native");
        assert!(!recipe_catalog_is_valid(&[derived]));
    }
}

#[test]
fn resource_pool_settings_do_not_overlap_ordinary_database_settings_or_accept_instance_subjects() {
    let mut recipe = descriptor();
    recipe.id = "source.resource-pool-settings".into();
    recipe.selector = crate::facts::mssql::resource_pool_settings_selector();
    recipe.subjects.push(RecipeSubject::Shared(SharedResourceKind::Pool));
    let mut request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: crate::facts::mssql::resource_pool_settings_selection(),
        budget: CollectionBudget::default(),
    };
    assert!(request.validate().is_ok() && recipe.accepts(&request));
    let mut ordinary = descriptor();
    ordinary.selector = RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings));
    assert!(!ordinary.accepts(&request));
    assert!(recipe_catalog_is_valid(&[ordinary, recipe.clone()]));
    request.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Settings);
    assert!(!recipe.accepts(&request));
    request.selection = crate::facts::mssql::resource_pool_settings_selection();
    request.subject = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("server"),
            native: NativeIdentity::new("process"),
        },
    };
    assert!(request.validate().is_err());
}
