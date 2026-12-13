//! Names accepted by collect once come from the selected provider's advertised recipes.
use culprit_core::telemetry::{CollectionSelection, RecipeDescriptor, RecipeSelector, TelemetryCollection};
use culprit_model::error::Result;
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
            culprit_model::error::Error::new(
                culprit_model::error::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            )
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
mod tests;
