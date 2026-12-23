//! Use the registered constructor for both the advertised selector and its admitted baseline.
use super::super::MssqlBinding;
use super::{Constructor, MssqlFrozenKind};
use crate::SourceProfileAdmission;
use culprit_core::telemetry::{CollectionRequest, TelemetrySource};
#[cfg(feature = "collector")]
use culprit_core::telemetry::{RecipeAdmission, RecipeSelector};
use culprit_model::Result;
use culprit_protocol::{CollectionStop, RecipePurpose};

#[cfg(feature = "collector")]
pub(crate) fn profile_selectors() -> Vec<RecipeSelector> {
    let mut selectors = Vec::new();
    for recipe in super::registered_declarations() {
        if recipe.purpose == RecipePurpose::Baseline
            && matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_))
            && !selectors.contains(&recipe.selector)
        {
            selectors.push(recipe.selector.clone());
        }
    }
    selectors
}

pub(in crate::registry::mssql) fn profile_source(
    binding: &MssqlBinding,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    let refused = || CollectionStop::SourceChanged.error();
    let selector = profile.selector();
    let registration = super::registrations()
        .find(|registration| {
            registration.purpose == RecipePurpose::Baseline
                && profile.builtin_policy().is_none_or(|policy| registration.native.id == policy.recipe_id)
                && registration.selector == selector
                && registration.accepts(request)
        })
        .ok_or_else(refused)?;
    let profile = Some(profile);
    match registration.constructor {
        Constructor::Declared(read) => binding.declared_source(read, request, profile),
        Constructor::Catalog(read) => binding.catalog_source(read, request, profile),
        Constructor::QueryHistory => binding.query_history_source(request, super::history_selection(request)?, profile),
        Constructor::ResourceHistory => {
            binding.resource_history_source(request, super::resource_history_selection(request)?, profile)
        }
        Constructor::Deadlocks => binding.deadlock_source(request, super::deadlock_selection(request, true)?, profile),
        Constructor::Frozen(MssqlFrozenKind::MissingIndexes) => binding.missing_indexes_source(request, profile),
        Constructor::Frozen(MssqlFrozenKind::QueryPlan(point)) => binding.query_plan_source(point, request, profile),
        Constructor::Frozen(MssqlFrozenKind::Replication) => binding.replication_source(request, profile),
        Constructor::Frozen(MssqlFrozenKind::Census) => binding.census_source(request, profile),
        Constructor::Frozen(MssqlFrozenKind::Settings) => binding.settings_source(request, profile),
        Constructor::Frozen(MssqlFrozenKind::Cleanup) => binding.cleanup_source(request, profile),
        Constructor::Frozen(MssqlFrozenKind::Counters(point)) => binding.counter_source(point, request, profile),
        Constructor::Frozen(MssqlFrozenKind::Operational) => binding.operational_source(request, profile),
        _ => Err(refused()),
    }
}
