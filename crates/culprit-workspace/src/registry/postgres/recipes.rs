//! One native registration catalog owns declarations, dispatch and shared-resource routes, without source I/O.

use super::builtin_safety;
use super::telemetry::{
    activity, blocking, bound_source, invalid, job_source, progress, readable_secondary_recovery, required_major,
    transaction_metadata,
};
use culprit_core::telemetry::NativeDataset;
use culprit_core::{read_adapter::postgres_page_dataset, telemetry::*};
use culprit_model::error::{Error, ErrorCode, Result};
use culprit_model::identity::{SharedResourceIdentity, SharedResourceKind};
use culprit_portable_roster::engine_ids;
use culprit_postgres_portable::capture::PostgresDataset;
use culprit_postgres_provider::{
    PostgresProvider,
    capture::{
        PageRead as Recipe, activity_budget, current_work_budget, definition_budget, job_budget, progress_budget,
        settings_budget, statement_budget,
    },
};
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::RecipeSubject;
use culprit_protocol::{CollectionBudget, CollectionSubject};

#[derive(Clone, Copy)]
enum Route {
    Activity,
    Blocking,
    Jobs,
    MaintenanceProgress,
    CurrentRequestWork,
    TransactionMetadata,
    ReadableSecondaryRecovery,
    Snapshot(Recipe),
}
impl Route {
    fn collection(self) -> TelemetryCollection {
        match self {
            Self::Jobs => TelemetryCollection::Snapshot(SnapshotDataset::Jobs),
            Self::Activity => TelemetryCollection::Activity,
            Self::Blocking => TelemetryCollection::Activity,
            Self::MaintenanceProgress => TelemetryCollection::Snapshot(SnapshotDataset::MaintenanceProgress),
            Self::CurrentRequestWork => TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestWork),
            Self::TransactionMetadata => TelemetryCollection::Snapshot(SnapshotDataset::Native(
                NativeDataset::Postgres(PostgresDataset::TransactionMetadata),
            )),
            Self::ReadableSecondaryRecovery => {
                TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery)
            }
            Self::Snapshot(recipe) => TelemetryCollection::Snapshot(postgres_page_dataset(recipe)),
        }
    }
    fn selector(self) -> RecipeSelector {
        match self {
            Self::MaintenanceProgress => RecipeSelector::Focused(FocusedRecipeKind::MaintenanceProgress),
            Self::CurrentRequestWork => RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
            Self::Blocking => RecipeSelector::Focused(FocusedRecipeKind::Blocking),
            _ => RecipeSelector::Collection(self.collection()),
        }
    }
    fn bounded_budget(self, requested: &CollectionBudget) -> CollectionBudget {
        match self {
            Self::Jobs => job_budget(requested),
            Self::Activity => activity_budget(requested),
            Self::Blocking => blocking::bounded_budget(requested),
            Self::MaintenanceProgress => progress_budget(requested),
            Self::CurrentRequestWork => current_work_budget(requested),
            Self::TransactionMetadata => transaction_metadata::bounded_budget(requested),
            Self::ReadableSecondaryRecovery => readable_secondary_recovery::bounded_budget(requested),
            Self::Snapshot(Recipe::Settings) => settings_budget(requested),
            Self::Snapshot(Recipe::Statements) => statement_budget(requested),
            Self::Snapshot(Recipe::Definitions) => definition_budget(requested),
            Self::Snapshot(_) => requested.clone(),
        }
    }
    #[cfg(any(test, feature = "collector"))]
    fn supports_profile(self) -> bool {
        matches!(self, Self::Activity | Self::Snapshot(Recipe::Settings | Recipe::Statements))
    }
    fn open_profile(
        self,
        driver: &PostgresProvider,
        request: &CollectionRequest,
        profile: &SourceProfileAdmission,
    ) -> Result<Box<dyn TelemetrySource>> {
        match self {
            Self::Activity => activity::profile_source(driver, request, profile),
            Self::Snapshot(recipe @ (Recipe::Settings | Recipe::Statements)) => {
                request.subject.require_database()?;
                if self.bounded_budget(&request.budget) != request.budget {
                    return Err(invalid());
                }
                let guard = culprit_core::read_adapter::SourceProfileGuard::new(request, profile)?;
                snapshot_source_with_profile(driver, request, recipe, Some(guard))
            }
            _ => Err(unsupported()),
        }
    }
    fn open(self, driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
        match self {
            Self::Jobs => job_source(driver, request),
            Self::Activity => activity::source(driver, request),
            Self::TransactionMetadata => transaction_metadata::source(driver, request),
            Self::ReadableSecondaryRecovery => readable_secondary_recovery::source(driver, request),
            Self::Blocking => blocking::source(driver, request),
            Self::MaintenanceProgress | Self::CurrentRequestWork => progress::source(driver, request),
            Self::Snapshot(recipe) => snapshot_source(driver, request, recipe),
        }
    }
}

pub(super) fn snapshot_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    recipe: Recipe,
) -> Result<Box<dyn TelemetrySource>> {
    snapshot_source_with_profile(driver, request, recipe, None)
}
pub(super) fn snapshot_source_with_profile(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    recipe: Recipe,
    profile: Option<culprit_core::read_adapter::SourceProfileGuard>,
) -> Result<Box<dyn TelemetrySource>> {
    let required_major = required_major(profile.as_ref())?;
    let reader = driver.read_pages(
        recipe,
        request.subject.clone(),
        request.budget.clone(),
        profile.map(|guard| guard.native_guard()),
        required_major,
    );
    Ok(Box::new(bound_source(reader, request)?))
}
struct Registration {
    id: &'static str,
    version: u32,
    purpose: RecipePurpose,
    subject: RecipeSubject,
    route: Route,
}
impl Registration {
    const fn snapshot(id: &'static str, recipe: Recipe) -> Self {
        Self {
            id,
            version: 1,
            purpose: RecipePurpose::Investigation,
            subject: RecipeSubject::Database,
            route: Route::Snapshot(recipe),
        }
    }
    const fn baseline(mut self) -> Self {
        self.purpose = RecipePurpose::Baseline;
        self
    }
    const fn version(mut self, version: u32) -> Self {
        self.version = version;
        self
    }
    const fn shared(mut self, kind: SharedResourceKind) -> Self {
        self.subject = RecipeSubject::Shared(kind);
        self
    }
    fn descriptor(&self) -> RecipeDescriptor {
        RecipeDescriptor {
            id: self.id.into(),
            version: self.version,
            purpose: self.purpose,
            selector: self.route.selector(),
            subjects: vec![self.subject],
            budget: self.native_budget(),
            admission: builtin_safety::policy(self.id, self.version, self.route.selector(), &self.native_budget())
                .map(|policy| RecipeAdmission::BuiltinSafety(Box::new(policy)))
                .unwrap_or(RecipeAdmission::Unqualified),
        }
    }
    fn accepts(&self, request: &CollectionRequest) -> bool {
        self.route.selector().matches(request) && self.subject.accepts(&request.subject)
    }
    fn native_budget(&self) -> CollectionBudget {
        self.route.bounded_budget(&CollectionBudget::upper_limits())
    }
    fn bounded_request(&self, request: &CollectionRequest) -> CollectionRequest {
        let mut request = request.clone();
        request.budget = request.budget.intersection(&self.native_budget());
        request
    }
}

const REGISTRATIONS: &[Registration] = &[
    Registration {
        id: "postgres.readable-secondary-recovery",
        version: 1,
        purpose: RecipePurpose::Investigation,
        subject: RecipeSubject::Database,
        route: Route::ReadableSecondaryRecovery,
    },
    Registration {
        id: "postgres.transaction-metadata",
        version: 2,
        purpose: RecipePurpose::Investigation,
        subject: RecipeSubject::Database,
        route: Route::TransactionMetadata,
    },
    Registration {
        id: "postgres.timescale-jobs",
        version: 5,
        purpose: RecipePurpose::Investigation,
        subject: RecipeSubject::Database,
        route: Route::Jobs,
    },
    Registration {
        id: "postgres.activity",
        version: 4,
        purpose: RecipePurpose::Baseline,
        subject: RecipeSubject::Database,
        route: Route::Activity,
    },
    Registration {
        id: "postgres.maintenance-progress",
        version: 2,
        purpose: RecipePurpose::Investigation,
        subject: RecipeSubject::Database,
        route: Route::MaintenanceProgress,
    },
    Registration {
        id: "postgres.current-request-work",
        version: 2,
        purpose: RecipePurpose::Investigation,
        subject: RecipeSubject::Database,
        route: Route::CurrentRequestWork,
    },
    Registration {
        id: "postgres.blocking",
        version: 5,
        purpose: RecipePurpose::Investigation,
        subject: RecipeSubject::Database,
        route: Route::Blocking,
    },
    Registration::snapshot("postgres.statement-counters", Recipe::Statements).version(3).baseline(),
    Registration::snapshot("postgres.statement-definitions", Recipe::Definitions).version(2),
    Registration::snapshot("postgres.operational", Recipe::Operational).version(2).baseline(),
    Registration::snapshot("postgres.instance-operational", Recipe::InstanceOperational)
        .shared(SharedResourceKind::Instance)
        .baseline(),
    Registration::snapshot("postgres.settings", Recipe::Settings).version(2).baseline(),
    Registration::snapshot("postgres.tables", Recipe::Tables).baseline(),
    Registration::snapshot("postgres.indexes", Recipe::Indexes).baseline(),
    Registration::snapshot("postgres.replication", Recipe::Replication).baseline(),
    Registration::snapshot("postgres.sequences", Recipe::Sequences).baseline(),
    Registration::snapshot("postgres.cleanup", Recipe::Cleanup).baseline(),
    Registration::snapshot("postgres.columns", Recipe::Catalog(culprit_protocol::CatalogDefinitionKind::Columns)),
    Registration::snapshot(
        "postgres.foreign-keys",
        Recipe::Catalog(culprit_protocol::CatalogDefinitionKind::ForeignKeys),
    ),
    Registration::snapshot(
        "postgres.check-constraints",
        Recipe::Catalog(culprit_protocol::CatalogDefinitionKind::Checks),
    ),
    Registration::snapshot("postgres.objects", Recipe::Catalog(culprit_protocol::CatalogDefinitionKind::Objects)),
    Registration::snapshot("postgres.triggers", Recipe::Catalog(culprit_protocol::CatalogDefinitionKind::Triggers)),
    Registration::snapshot("postgres.partitions", Recipe::Catalog(culprit_protocol::CatalogDefinitionKind::Partitions)),
    Registration::snapshot("postgres.statistics", Recipe::Catalog(culprit_protocol::CatalogDefinitionKind::Statistics)),
];

#[cfg(any(test, feature = "collector"))]
pub(crate) fn profile_selectors() -> Vec<RecipeSelector> {
    REGISTRATIONS
        .iter()
        .filter(|registration| registration.purpose == RecipePurpose::Baseline && registration.route.supports_profile())
        .map(|registration| registration.route.selector())
        .collect()
}
pub(crate) fn profile_source(
    driver: &PostgresProvider,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    let registration = REGISTRATIONS
        .iter()
        .find(|registration| registration.purpose == RecipePurpose::Baseline && registration.accepts(request))
        .ok_or_else(unsupported)?;
    registration.route.open_profile(driver, request, profile)
}

pub(crate) fn declarations() -> Vec<RecipeDescriptor> {
    REGISTRATIONS.iter().map(Registration::descriptor).collect()
}

pub(super) fn collections_for(resource: &SharedResourceIdentity) -> Vec<TelemetryCollection> {
    if resource.engine != engine_ids::POSTGRES {
        return Vec::new();
    }
    let subject = CollectionSubject::Shared { resource: resource.clone() };
    REGISTRATIONS
        .iter()
        .filter(|registration| registration.subject.accepts(&subject))
        .map(|registration| registration.route.collection())
        .collect()
}

pub(crate) fn open(driver: &PostgresProvider, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    if matches!(&request.subject, CollectionSubject::Shared { resource } if resource.engine != engine_ids::POSTGRES) {
        return Err(unsupported());
    }
    let registration =
        REGISTRATIONS.iter().find(|registration| registration.accepts(request)).ok_or_else(unsupported)?;
    let bounded = registration.bounded_request(request);
    bounded.budget.validate()?;
    registration.route.open(driver, &bounded)
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
}

#[cfg(test)]
mod tests;
