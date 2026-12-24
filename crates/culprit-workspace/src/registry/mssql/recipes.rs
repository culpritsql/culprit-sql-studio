//! The SQL Server catalog installs native declarations with their selectors, subjects and readers.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use super::builtin_safety;
use crate::SourceProfileAdmission;
use culprit_core::telemetry::*;
use culprit_model::{Result, SharedResourceIdentity};
use culprit_mssql_provider::capture_budgets::declared_budget;
use culprit_mssql_provider::capture_recipes::{CaptureRead, DECLARED, Selects};
use culprit_mssql_provider::{DeadlockSelection, HistorySelection, ManagedInstanceSelection, ResourceHistorySelection};
use culprit_protocol::{CollectionStop, CollectionSubject, DatasetFields, RecipePurpose};

/// A row of the table with the selector that this host's requests name.
struct Registration {
    read: &'static CaptureRead,
    selector: RecipeSelector,
}
impl Registration {
    fn new(read: &'static CaptureRead) -> Self {
        let selector = match read.selects {
            Selects::QueryHistory => RecipeSelector::Collection(TelemetryCollection::QueryHistory),
            Selects::ResourceHistory => RecipeSelector::Collection(TelemetryCollection::ResourceHistory),
            Selects::DeadlockHistory => RecipeSelector::Collection(TelemetryCollection::DeadlockHistory),
            Selects::Dataset(dataset) => RecipeSelector::Collection(TelemetryCollection::Snapshot(installed(dataset))),
            Selects::Source(dataset, source) => {
                RecipeSelector::source(TelemetryCollection::Snapshot(installed(dataset)), source)
            }
            Selects::Activity => RecipeSelector::Collection(TelemetryCollection::Activity),
            Selects::Blocking => RecipeSelector::Focused(FocusedRecipeKind::Blocking),
            Selects::CurrentRequestWork => RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
            Selects::Focused(kind) => RecipeSelector::Focused(FocusedRecipeKind::Mssql(kind)),
            Selects::Question(question) => SourceReadQuestion::Mssql(question).selector(),
        };
        Self { read, selector }
    }
    fn descriptor(&self) -> RecipeDescriptor {
        let budget = declared_budget(self.read);
        RecipeDescriptor {
            id: self.read.id.into(),
            version: self.read.version,
            purpose: self.read.purpose,
            selector: self.selector.clone(),
            subjects: self.read.subjects.to_vec(),
            admission: builtin_safety::policy(self.read, self.selector.clone(), &budget)
                .map(|policy| RecipeAdmission::BuiltinSafety(Box::new(policy)))
                .unwrap_or(RecipeAdmission::Unqualified),
            budget,
        }
    }
    fn accepts(&self, request: &CollectionRequest) -> bool {
        let provider_matches = match &request.subject {
            CollectionSubject::Database => true,
            CollectionSubject::ConfiguredConnection { .. } => false,
            CollectionSubject::Shared { resource } => resource.engine == culprit_mssql_portable::ID,
        };
        provider_matches
            && self.selector.matches(request)
            && self.read.subjects.iter().any(|subject| subject.accepts(&request.subject))
    }
    fn bounded_request(&self, request: &CollectionRequest) -> CollectionRequest {
        let mut request = request.clone();
        request.budget = request.budget.intersection(&declared_budget(self.read));
        request
    }
}

/// The dataset that a row names, among those of every installed engine.
fn installed(dataset: DatasetFields<MssqlDataset>) -> SnapshotDataset {
    dataset
        .try_map_native(|native| Some(NativeDataset::Mssql(native)))
        .expect("this host installs SQL Server's datasets")
}

/// Every installed recipe, one for each row of the table.
fn registrations() -> impl Iterator<Item = &'static Registration> {
    static ROWS: std::sync::LazyLock<Vec<Registration>> =
        std::sync::LazyLock::new(|| DECLARED.iter().map(Registration::new).collect());
    ROWS.iter()
}

pub(crate) fn declarations() -> Vec<RecipeDescriptor> {
    registered_declarations().to_vec()
}

/// Registrations and their compiled statements are immutable for this binary.
pub(super) fn registered_declarations() -> &'static [RecipeDescriptor] {
    static INSTALLED: std::sync::LazyLock<Vec<RecipeDescriptor>> =
        std::sync::LazyLock::new(|| registrations().map(Registration::descriptor).collect());
    &INSTALLED
}

/// Discovery has already observed the native platform. Derive its routes from the same registrations without
/// equating this platform filter with live permissions, retained evidence or production work qualification.
pub(super) fn collections_for(resource: &SharedResourceIdentity, edition: i64) -> Vec<TelemetryCollection> {
    let subject = CollectionSubject::Shared { resource: resource.clone() };
    let mut collections = Vec::new();
    for registration in registrations() {
        if registration.read.subjects.iter().any(|kind| kind.accepts(&subject))
            && registration.read.advertised_on(edition)
        {
            let Some(collection) = registration.selector.discoverable_collection() else { continue };
            if !collections.contains(&collection) {
                collections.push(collection);
            }
        }
    }
    collections
}

pub(super) fn deadlock_selection(request: &CollectionRequest, profiled: bool) -> Result<DeadlockSelection> {
    request.validate()?;
    let CollectionSelection::DeadlockHistory { from, until } = &request.selection else {
        return Err(culprit_read::invalid_source());
    };
    DeadlockSelection::new(&request.subject, from, until, &request.budget, profiled)
}

pub(super) fn managed_instance_selection(request: &CollectionRequest) -> Result<ManagedInstanceSelection> {
    if request.collection() != TelemetryCollection::ResourceHistory {
        return Err(culprit_read::invalid_source());
    }
    ManagedInstanceSelection::new(&request.subject, request.bounds()?, &request.budget)
}

pub(super) fn resource_history_selection(request: &CollectionRequest) -> Result<ResourceHistorySelection> {
    if request.collection() != TelemetryCollection::ResourceHistory {
        return Err(culprit_read::invalid_source());
    }
    ResourceHistorySelection::new(request.subject.clone(), request.bounds()?, request.budget.clone())
}

pub(super) fn history_selection(request: &CollectionRequest) -> Result<HistorySelection> {
    let CollectionSelection::QueryHistory { from, until } = &request.selection else {
        return Err(culprit_read::invalid_source());
    };
    HistorySelection::new(from, until, request.budget.clone())
}

/// The recipe that answers a request, and the request within the recipe's budget.
pub(super) fn ordinary(request: &CollectionRequest) -> Result<(&'static CaptureRead, CollectionRequest)> {
    request.validate()?;
    let recipe = registrations().find(|recipe| recipe.accepts(request)).ok_or_else(|| {
        culprit_model::Error::new(culprit_model::ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
    })?;
    let bounded = recipe.bounded_request(request);
    bounded.budget.validate()?;
    Ok((recipe.read, bounded))
}

/// The recipe that a profile admits. A built-in policy names it. A measured one, which has no policy, covers a
/// baseline recipe.
pub(super) fn profiled(request: &CollectionRequest, profile: &SourceProfileAdmission) -> Result<&'static CaptureRead> {
    let selector = profile.selector();
    let policy = profile.builtin_policy();
    let purpose = policy.map_or(RecipePurpose::Baseline, |policy| policy.purpose);
    registrations()
        .find(|recipe| {
            recipe.read.purpose == purpose
                && recipe.selector == selector
                && policy.is_none_or(|policy| recipe.read.id == policy.recipe_id && recipe.read.builtin_safety)
                && recipe.accepts(request)
        })
        .map(|recipe| recipe.read)
        .ok_or_else(|| CollectionStop::SourceChanged.error())
}

/// What the collector can keep collecting under a built-in profile.
#[cfg(feature = "collector")]
pub(crate) fn profile_selectors() -> Vec<RecipeSelector> {
    let mut selectors = Vec::new();
    for recipe in registered_declarations() {
        if recipe.purpose == RecipePurpose::Baseline
            && matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_))
            && !selectors.contains(&recipe.selector)
        {
            selectors.push(recipe.selector.clone());
        }
    }
    selectors
}

#[cfg(test)]
pub(super) mod tests;
