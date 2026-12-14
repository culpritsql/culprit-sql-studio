//! Attach the native file recipes to the installed telemetry roster.
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
use culprit_protocol::recipes::RecipeSubject;
use culprit_sqlite_provider::sources::FileRecipe;

fn descriptor(recipe: &FileRecipe<NativeDataset>) -> RecipeDescriptor {
    RecipeDescriptor {
        id: recipe.id.into(),
        version: 1,
        purpose: recipe.purpose(),
        selector: RecipeSelector::Collection(TelemetryCollection::Snapshot(recipe.dataset)),
        subjects: vec![RecipeSubject::Database],
        budget: CollectionBudget::upper_limits(),
        admission: RecipeAdmission::Unqualified,
    }
}

pub(in crate::registry) fn declarations() -> Vec<RecipeDescriptor> {
    FileRecipe::ALL.iter().map(descriptor).collect()
}

pub(super) fn select(request: &CollectionRequest) -> Result<FileRecipe<NativeDataset>> {
    FileRecipe::select(&request.subject, &request.selection)
}

pub(super) fn bounded_request(request: &CollectionRequest, recipe: &FileRecipe<NativeDataset>) -> CollectionRequest {
    let mut bounded = request.clone();
    bounded.budget = bounded.budget.intersection(&descriptor(recipe).budget);
    bounded
}

#[cfg(test)]
mod tests;
