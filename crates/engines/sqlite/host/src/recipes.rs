//! Attach the declared file reads to the installed telemetry roster.
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
use culprit_protocol::recipes::RecipeSubject;
use culprit_sqlite_provider::sources::{READS, Read};

fn descriptor(read: &Read) -> RecipeDescriptor {
    RecipeDescriptor {
        id: read.id.into(),
        version: read.version,
        late_by_seconds: 0,
        purpose: read.purpose,
        selector: RecipeSelector::Collection(TelemetryCollection::Snapshot(read.dataset.recorded())),
        subjects: vec![RecipeSubject::Database],
        budget: CollectionBudget::upper_limits(),
        admission: RecipeAdmission::Unqualified,
    }
}

pub(super) fn declarations() -> Vec<RecipeDescriptor> {
    READS.iter().map(descriptor).collect()
}

pub(super) fn select(request: &CollectionRequest) -> Result<&'static Read> {
    Read::select(&request.subject, &request.selection)
}

pub(super) fn bounded_request(request: &CollectionRequest, read: &Read) -> CollectionRequest {
    let mut bounded = request.clone();
    bounded.budget = bounded.budget.intersection(&descriptor(read).budget);
    bounded
}

#[cfg(test)]
mod tests;
