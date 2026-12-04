//! One native file catalog owns declaration and selection. Availability still depends on the actual file.
use super::*;
use culprit_sqlite_knowledge::reads::{FileDataset, RECIPES};

pub(super) struct Registration {
    id: &'static str,
    pub dataset: SnapshotDataset,
    purpose: RecipePurpose,
}
impl Registration {
    fn from_read(dataset: FileDataset, id: &'static str) -> Self {
        use FileDataset::*;
        let (dataset, purpose) = match dataset {
            Settings => (SnapshotDataset::Settings, RecipePurpose::Baseline),
            Operational => (SnapshotDataset::Operational, RecipePurpose::Baseline),
            Tables => (SnapshotDataset::Tables, RecipePurpose::Investigation),
            Indexes => (SnapshotDataset::Indexes, RecipePurpose::Investigation),
            Columns => (SnapshotDataset::Columns, RecipePurpose::Investigation),
            ForeignKeys => (SnapshotDataset::ForeignKeys, RecipePurpose::Investigation),
            Objects => (SnapshotDataset::Objects, RecipePurpose::Investigation),
            Triggers => (SnapshotDataset::Triggers, RecipePurpose::Investigation),
            Statistics => (SnapshotDataset::Statistics, RecipePurpose::Investigation),
            Sequences => (SnapshotDataset::Sequences, RecipePurpose::Investigation),
            Sizes | QueryLog | Integrity | WalFile => unreachable!("file read is not a retained recipe"),
        };
        Self { id, dataset, purpose }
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

pub(crate) fn declarations() -> Vec<RecipeDescriptor> {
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
