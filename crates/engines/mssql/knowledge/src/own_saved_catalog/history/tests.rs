use super::*;
use crate::test_support::indexed_views::view;
use culprit_model::{
    DatabaseIdentity, OriginalDigest, ResetMarker, catalog::CatalogExpression, coverage::StateSourceCoverage,
};
use culprit_protocol::{
    CollectionTarget, DatasetFields,
    saved_catalog::{CatalogUse, SavedCatalogRow},
};

type Fact = MssqlFact<(), (), ()>;

fn indexes<'a>(
    target: &'a CollectionTarget,
    sources: &'a [StateSourceCoverage],
    rows: &'a [Fact],
) -> CatalogRead<'a, Fact> {
    CatalogRead {
        target,
        used: CatalogUse::Judged,
        dataset: DatasetFields::Indexes,
        observed_until: "2026-11-11T05:10:00Z",
        sources,
        rows: rows.iter().map(|fact| Some(SavedCatalogRow::Own(fact))).collect(),
        complete: true,
    }
}

fn index(name: &str) -> Fact {
    Fact::MssqlIndex(Box::new(MssqlIndexSnapshot { name: name.into(), ..view() }))
}

fn target() -> CollectionTarget {
    CollectionTarget::Database(DatabaseIdentity::server(crate::ID, "shop", "example.invalid", 1433, None))
}

#[test]
fn index_events_keep_the_position_in_each_original_even_when_sorted_differently() {
    let target = target();
    let sources = [StateSourceCoverage::collected("indexes".into(), 2)];
    let before = [index("retired"), index("kept")];
    let after = [index("kept"), index("new")];
    let compare = |a: &[Fact], b: &[Fact]| {
        compare(CatalogFamily::Indexes, &indexes(&target, &sources, a), &indexes(&target, &sources, b))
    };
    let changes = compare(&before, &after).unwrap();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0].object.as_deref(), Some("new"));
    assert!(matches!(changes[0].rows, ChangedObject::Appeared { current: 1 }));
    assert_eq!(changes[1].object.as_deref(), Some("retired"));
    assert!(matches!(changes[1].rows, ChangedObject::Disappeared { previous: 0 }));
    let mut changed = after;
    let Fact::MssqlIndex(first) = &mut changed[0] else { panic!() };
    first.disabled = true;
    let changes = compare(&before, &changed).unwrap();
    assert!(matches!(changes[0].rows, ChangedObject::Changed { previous: 1, current: 0 }));
}

#[test]
fn losing_visibility_is_not_a_drop_and_duplicate_or_ambiguous_names_are_refused() {
    let target = target();
    let sources = [StateSourceCoverage::collected("indexes".into(), 1)];
    let none = [StateSourceCoverage::collected("indexes".into(), 0)];
    let rows = [index("revenue")];
    let original = indexes(&target, &sources, &rows);
    let empty = indexes(&target, &none, &[]);
    let changes = |next: &CatalogRead<'_, Fact>| compare(CatalogFamily::Indexes, &original, next);
    assert_eq!(compare(CatalogFamily::Indexes, &empty, &original).unwrap().len(), 1);
    assert!(matches!(changes(&empty), Err(Issue::PartialCatalog)));
    let mut partial = indexes(&target, &sources, &rows);
    partial.complete = false;
    assert!(matches!(changes(&partial), Err(Issue::PartialCatalog)));
    assert!(matches!(changes(&indexes(&target, &[], &rows)), Err(Issue::PartialCatalog)));
    let insufficient = [StateSourceCoverage::observed("indexes".into(), 1, false)];
    assert!(matches!(changes(&indexes(&target, &insufficient, &rows)), Err(Issue::PartialCatalog)));
    let mut wrong = indexes(&target, &sources, &rows);
    wrong.dataset = DatasetFields::Tables;
    assert!(matches!(changes(&wrong), Err(Issue::PartialCatalog)));
    let two = [StateSourceCoverage::collected("indexes".into(), 2)];
    let duplicate = [index("revenue"), index("revenue")];
    assert!(matches!(changes(&indexes(&target, &two, &duplicate)), Err(Issue::AmbiguousCatalog)));
    assert!(matches!(changes(&indexes(&target, &sources, &[index("REVENUE")])), Err(Issue::AmbiguousCatalog)));
    let mut other = index("revenue");
    let Fact::MssqlIndex(i) = &mut other else { panic!() };
    i.parent_object.database_id += 1;
    assert!(matches!(changes(&indexes(&target, &sources, &[other])), Err(Issue::UnqualifiedCatalogScope)));
}

#[test]
fn index_identity_and_native_definition_matter_but_usage_and_parent_timestamps_do_not() {
    let original = view();
    let changed = |alter: fn(&mut MssqlIndexSnapshot)| {
        let mut next = original.clone();
        alter(&mut next);
        original.definition_changed(&next)
    };
    assert!(changed(|i| i.parent_kind = crate::catalog::indexes::MssqlIndexParentKind::Table));
    assert!(changed(|i| i.index_id += 1));
    assert!(changed(|i| i.type_code = 2));
    assert!(changed(|i| i.unique = false));
    assert!(changed(|i| i.primary_key = true));
    assert!(changed(|i| i.disabled = true));
    let mut current = original.clone();
    current.parent_modified_without_offset = "2026-11-11T00:00:00.000".into();
    current.reserved_bytes = Some(culprit_model::Counter::new(2048));
    assert!(!original.definition_changed(&current));
    current.filter = Some(CatalogExpression::version_only("amount > 10"));
    assert!(original.definition_changed(&current));
    let mut next = current.clone();
    assert!(!next.definition_changed(&current));
    next.filter = Some(CatalogExpression::version_only("amount > 11"));
    assert!(next.definition_changed(&current));
    next.filter.as_mut().unwrap().native_sha256 = Some(OriginalDigest::withheld());
    assert!(!current.definition_changed(&next));
    assert!(!next.definition_changed(&current));
    next.filter.as_mut().unwrap().native_sha256 = None;
    assert!(!next.definition_changed(&current));
}

#[test]
fn a_column_ignores_unrelated_table_modifications_but_detects_a_type_or_definition_change() {
    let original = MssqlColumnDefinition {
        table: view().parent_object,
        schema: "reporting".into(),
        table_name: "Revenue".into(),
        column_id: 1,
        name: "amount".into(),
        table_modified_without_offset: "2026-11-11T00:00:00.000".into(),
        user_type_id: 106,
        system_type_id: 106,
        type_schema: "sys".into(),
        type_name: "decimal".into(),
        max_length: 9,
        precision: 12,
        scale: 2,
        nullable: false,
        identity: false,
        computed: None,
        default: None,
        collation: None,
    };
    let mut current = original.clone();
    current.table_modified_without_offset = "2026-11-11T00:00:01.000".into();
    assert!(!column_changed(&original, &current));
    let changed = |alter: fn(&mut MssqlColumnDefinition)| {
        let mut next = current.clone();
        alter(&mut next);
        column_changed(&original, &next)
    };
    assert!(changed(|c| c.column_id += 1));
    assert!(changed(|c| c.user_type_id += 1));
    assert!(changed(|c| c.system_type_id += 1));
    assert!(changed(|c| c.type_schema = "shop".into()));
    assert!(changed(|c| c.type_name = "price".into()));
    assert!(changed(|c| c.max_length = 17));
    assert!(changed(|c| c.precision = 15));
    assert!(changed(|c| c.scale = 4));
    assert!(changed(|c| c.nullable = true));
    assert!(changed(|c| c.identity = true));
    assert!(changed(|c| c.collation = Some("Latin1_General_CI_AS".into())));
    assert!(changed(|c| c.computed = Some(CatalogExpression::version_only("quantity * price"))));
    assert!(changed(|c| c.default = Some(CatalogExpression::version_only("0"))));
}

#[test]
fn statistics_updates_need_the_same_statistic_and_a_strictly_later_measured_time() {
    let original = MssqlStatisticsSnapshot {
        table: view().parent_object,
        schema: "reporting".into(),
        table_name: "Revenue".into(),
        statistics_id: 33,
        name: "daily".into(),
        auto_created: false,
        user_created: true,
        no_recompute: false,
        memory_optimized: false,
        properties_available: true,
        last_updated_without_offset: Some("2026-11-10T09:00:00.200".into()),
        rows: None,
        rows_sampled: None,
        histogram_steps: None,
        unfiltered_rows: None,
        modifications: None,
        modifications_reset: ResetMarker::Unknown,
    };
    let mut later = original.clone();
    later.last_updated_without_offset = Some("2026-11-10T09:00:00.2000000".into());
    assert!(!refreshed(&original, &later));
    later.last_updated_without_offset = Some("2026-11-10T09:00:01.000".into());
    assert!(refreshed(&original, &later));
    assert!(!refreshed(&later, &original));
    later.statistics_id += 1;
    assert!(!refreshed(&original, &later));
    later.statistics_id -= 1;
    later.properties_available = false;
    assert!(!refreshed(&original, &later));
    later.last_updated_without_offset = None;
    assert!(!refreshed(&original, &later));
}
