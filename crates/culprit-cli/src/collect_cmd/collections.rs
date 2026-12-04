//! Names accepted by collect once come from the selected provider's advertised recipes.
use culprit_core::{
    Result,
    telemetry::{CollectionSelection, RecipeDescriptor, RecipeSelector, TelemetryCollection},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct SnapshotNames(BTreeMap<String, Option<CollectionSelection>>);

impl SnapshotNames {
    pub(super) fn from_recipes(recipes: &[RecipeDescriptor]) -> Result<Self> {
        let mut names = Self::default();
        for recipe in recipes {
            let Some(TelemetryCollection::Snapshot(dataset)) = recipe.selector.discoverable_collection() else {
                continue;
            };
            let (name, selection) = match &recipe.selector {
                RecipeSelector::Collection(_) => {
                    (dataset.qualified_name()?, CollectionSelection::plain_snapshot(dataset))
                }
                RecipeSelector::Source { source, .. } => {
                    (recipe.id.clone(), CollectionSelection::source_snapshot(dataset, source.to_string()))
                }
                RecipeSelector::Focused(_) => continue,
            };
            if let Some((_, short)) = name.split_once('.') {
                names.register(short.to_owned(), &selection);
            }
            names.register(name, &selection);
        }
        Ok(names)
    }
    fn register(&mut self, name: String, selection: &CollectionSelection) {
        self.0
            .entry(name)
            .and_modify(|previous| {
                if previous.as_ref() != Some(selection) {
                    *previous = None;
                }
            })
            .or_insert_with(|| Some(selection.clone()));
    }
    pub(super) fn resolve(&self, name: &str) -> Result<CollectionSelection> {
        self.0.get(name).and_then(Option::as_ref).cloned().ok_or_else(|| {
            culprit_core::Error::new(culprit_core::ErrorCode::Unsupported, culprit_core::t!("collection.unsupported"))
        })
    }
}

pub(super) fn names(recipes: &[RecipeDescriptor]) -> Result<BTreeSet<String>> {
    let snapshots = SnapshotNames::from_recipes(recipes)?;
    let mut names =
        snapshots.0.into_iter().filter_map(|(name, selection)| selection.map(|_| name)).collect::<BTreeSet<_>>();
    for recipe in recipes {
        if let RecipeSelector::Collection(collection) = recipe.selector {
            let name = match collection {
                TelemetryCollection::Activity => "activity",
                TelemetryCollection::QueryHistory => "query-history",
                TelemetryCollection::ResourceHistory => "resource-history",
                TelemetryCollection::DeadlockHistory => "deadlock-history",
                _ => continue,
            };
            names.insert(name.to_owned());
        }
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::telemetry::{MssqlDataset, SnapshotDataset};
    #[test]
    fn collection_discovery_and_selection_follow_the_registered_recipe() {
        let registration = culprit_workspace::registry::registration(culprit_core::engine_ids::MSSQL).unwrap();
        let recipes = registration.telemetry_recipes();
        let choices = SnapshotNames::from_recipes(recipes).unwrap();
        let expected = CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::SuspectPages));
        for name in ["suspect-pages", "mssql.suspect-pages"] {
            assert!(names(recipes).unwrap().contains(name));
            assert_eq!(choices.resolve(name).unwrap(), expected);
        }
        assert!(choices.resolve("mssql.focused-page-wait").is_err());
        let other = culprit_workspace::registry::registration(culprit_core::engine_ids::MYSQL).unwrap();
        assert!(SnapshotNames::from_recipes(other.telemetry_recipes()).unwrap().resolve("suspect-pages").is_err());
    }

    #[test]
    fn ambiguous_short_names_require_the_qualified_name_regardless_of_recipe_order() {
        let registration = culprit_workspace::registry::registration(culprit_core::engine_ids::MSSQL).unwrap();
        let recipes = registration.telemetry_recipes();
        let find = |name| recipes.iter().find(|recipe| recipe.id == name).unwrap().clone();
        let snapshot = find("mssql.suspect-pages");
        let mut source = find("mssql.resource-pool-settings");
        source.id = "custom.suspect-pages".into();
        for declarations in [[snapshot.clone(), source.clone()], [source.clone(), snapshot.clone()]] {
            let choices = SnapshotNames::from_recipes(&declarations).unwrap();
            assert!(choices.resolve("suspect-pages").is_err());
            assert!(!names(&declarations).unwrap().contains("suspect-pages"));
            assert_ne!(
                choices.resolve("custom.suspect-pages").unwrap(),
                choices.resolve("mssql.suspect-pages").unwrap()
            );
        }
    }
}
