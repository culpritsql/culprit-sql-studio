use super::*;
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::SnapshotDataset;
use culprit_mssql_portable::capture::MssqlDataset;
#[test]
fn collection_discovery_and_selection_follow_the_registered_recipe() {
    let registration = culprit_workspace::registry::registration(culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let recipes = registration.telemetry_recipes();
    let choices = SnapshotNames::from_recipes(recipes).unwrap();
    let expected =
        CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::SuspectPages)));
    for name in ["suspect-pages", "mssql.suspect-pages"] {
        assert!(names(recipes).unwrap().contains(name));
        assert_eq!(choices.resolve(name).unwrap(), expected);
    }
    assert!(choices.resolve("mssql.focused-page-wait").is_err());
    let other = culprit_workspace::registry::registration(culprit_portable_roster::engine_ids::MYSQL).unwrap();
    assert!(SnapshotNames::from_recipes(other.telemetry_recipes()).unwrap().resolve("suspect-pages").is_err());
}

#[test]
fn ambiguous_short_names_require_the_qualified_name_regardless_of_recipe_order() {
    let registration = culprit_workspace::registry::registration(culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let recipes = registration.telemetry_recipes();
    let find = |name| recipes.iter().find(|recipe| recipe.id == name).unwrap().clone();
    let snapshot = find("mssql.suspect-pages");
    let mut source = find("mssql.resource-pool-settings");
    source.id = "custom.suspect-pages".into();
    for declarations in [[snapshot.clone(), source.clone()], [source.clone(), snapshot.clone()]] {
        let choices = SnapshotNames::from_recipes(&declarations).unwrap();
        assert!(choices.resolve("suspect-pages").is_err());
        assert!(!names(&declarations).unwrap().contains("suspect-pages"));
        assert_ne!(choices.resolve("custom.suspect-pages").unwrap(), choices.resolve("mssql.suspect-pages").unwrap());
    }
}
