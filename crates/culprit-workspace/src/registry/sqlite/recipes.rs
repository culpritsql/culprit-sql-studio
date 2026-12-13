//! One native file catalog owns declaration and selection. Availability still depends on the actual file.

use culprit_core::telemetry::*;
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::RecipeSubject;
use culprit_protocol::{CollectionBudget, CollectionSubject};
use culprit_sqlite_provider::sources::{FileDataset, RECIPES};

pub(super) struct Registration {
    id: &'static str,
    pub(super) dataset: SnapshotDataset,
    pub(super) native_dataset: FileDataset,
    purpose: RecipePurpose,
}
impl Registration {
    fn from_read(dataset: FileDataset, id: &'static str) -> Self {
        let wire = culprit_core::facts::sqlite::selected::snapshot_dataset(dataset)
            .expect("a selected file recipe has a wire dataset");
        let purpose = if dataset.is_baseline() { RecipePurpose::Baseline } else { RecipePurpose::Investigation };
        Self { id, dataset: wire, native_dataset: dataset, purpose }
    }

    fn selector(&self) -> RecipeSelector {
        RecipeSelector::Collection(TelemetryCollection::Snapshot(self.dataset))
    }
    fn descriptor(&self) -> RecipeDescriptor {
        RecipeDescriptor {
            id: self.id.into(),
            version: 1,
            purpose: self.purpose,
            selector: self.selector(),
            subjects: vec![RecipeSubject::Database],
            budget: CollectionBudget::upper_limits(),
            admission: RecipeAdmission::Unqualified,
        }
    }
    pub fn bounded_request(&self, requested: &CollectionRequest) -> CollectionRequest {
        let mut request = requested.clone();
        request.budget = request.budget.intersection(&self.descriptor().budget);
        request
    }
}

fn registrations() -> impl Iterator<Item = Registration> {
    RECIPES.iter().map(|&(dataset, id)| Registration::from_read(dataset, id))
}

pub(in crate::registry) fn declarations() -> Vec<RecipeDescriptor> {
    registrations().map(|recipe| recipe.descriptor()).collect()
}

pub(super) fn select(request: &CollectionRequest) -> Option<Registration> {
    if !matches!(request.subject, CollectionSubject::Database) {
        return None;
    }
    registrations().find(|recipe| recipe.selector().matches(request))
}

#[cfg(test)]
mod tests;
