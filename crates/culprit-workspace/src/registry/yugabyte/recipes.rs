//! Native YSQL declarations and dispatch use the same routes; PostgreSQL wire sharing grants no extra sources.

use culprit_core::{
    read_adapter::{BoundPagedReader, SnapshotSource, YugabytePageBinding},
    telemetry::*,
};
use culprit_model::error::{Error, ErrorCode, Result};
use culprit_protocol::CatalogDefinitionKind;
use culprit_protocol::CollectionBudget;
use culprit_protocol::RecipePurpose;
use culprit_yugabyte_provider::{PageRead as Recipe, SchemaRead, YugabyteProvider, activity_budget, progress_budget};

#[derive(Clone, Copy)]
enum Route {
    Activity,
    MaintenanceProgress,
    Operational,
    Snapshot(Recipe),
}
impl Route {
    fn collection(self) -> TelemetryCollection {
        match self {
            Self::Activity => TelemetryCollection::Activity,
            Self::MaintenanceProgress => TelemetryCollection::Snapshot(SnapshotDataset::MaintenanceProgress),
            Self::Operational => TelemetryCollection::Snapshot(SnapshotDataset::Operational),
            Self::Snapshot(recipe) => {
                TelemetryCollection::Snapshot(culprit_core::read_adapter::yugabyte_page_dataset(recipe))
            }
        }
    }
    fn selector(self) -> RecipeSelector {
        match self {
            Self::MaintenanceProgress => RecipeSelector::Focused(FocusedRecipeKind::MaintenanceProgress),
            _ => RecipeSelector::Collection(self.collection()),
        }
    }
    fn bounded_budget(self, requested: &CollectionBudget) -> CollectionBudget {
        match self {
            Self::Activity => activity_budget(requested),
            Self::MaintenanceProgress => progress_budget(requested),
            Self::Operational | Self::Snapshot(_) => requested.clone(),
        }
    }
    fn open(self, driver: &YugabyteProvider, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
        match self {
            Self::Activity => {
                let reader = culprit_core::read_adapter::BoundFrozenReader::new(
                    Box::new(driver.read_activity(&request.budget)),
                    culprit_core::read_adapter::bind_yugabyte_activity,
                    Into::into,
                );
                Ok(Box::new(culprit_core::read_adapter::FrozenSource::new(reader, request)?))
            }
            Self::MaintenanceProgress => {
                let origin = culprit_core::read_adapter::yugabyte_progress_origin(request)?;
                let reader = culprit_core::read_adapter::BoundFrozenReader::new(
                    Box::new(driver.read_progress(origin.into_owned(), &request.budget)),
                    culprit_core::read_adapter::bind_yugabyte_progress,
                    Into::into,
                );
                Ok(Box::new(culprit_core::read_adapter::FrozenSource::new(reader, request)?))
            }
            Self::Operational => {
                let native = driver.read_operational(&request.budget);
                Ok(Box::new(SnapshotSource::new(
                    culprit_core::read_adapter::BoundPagedReader::new(
                        native,
                        culprit_core::read_adapter::YugabyteOperationalBinding,
                    ),
                    request,
                )?))
            }
            Self::Snapshot(recipe) => {
                let native = driver.read_page_stream(recipe, &request.budget);
                Ok(Box::new(SnapshotSource::new(BoundPagedReader::new(native, YugabytePageBinding), request)?))
            }
        }
    }
}

struct Registration {
    id: &'static str,
    version: u32,
    purpose: RecipePurpose,
    route: Route,
}
impl Registration {
    const fn snapshot(id: &'static str, recipe: Recipe) -> Self {
        Self { id, version: 1, purpose: RecipePurpose::Investigation, route: Route::Snapshot(recipe) }
    }
    const fn baseline(mut self) -> Self {
        self.purpose = RecipePurpose::Baseline;
        self
    }
    fn descriptor(&self) -> RecipeDescriptor {
        RecipeDescriptor {
            id: self.id.into(),
            version: self.version,
            purpose: self.purpose,
            selector: self.route.selector(),
            subjects: vec![RecipeSubject::Database],
            budget: self.native_budget(),
            admission: RecipeAdmission::Unqualified,
        }
    }
    fn native_budget(&self) -> CollectionBudget {
        self.route.bounded_budget(&CollectionBudget::upper_limits())
    }
    fn accepts(&self, request: &CollectionRequest) -> bool {
        self.route.selector().matches(request) && RecipeSubject::Database.accepts(&request.subject)
    }
    fn bounded_request(&self, request: &CollectionRequest) -> CollectionRequest {
        let mut request = request.clone();
        request.budget = request.budget.intersection(&self.native_budget());
        request
    }
}

const REGISTRATIONS: &[Registration] = &[
    Registration { id: "yugabyte.activity", version: 2, purpose: RecipePurpose::Baseline, route: Route::Activity },
    Registration {
        id: "yugabyte.maintenance-progress",
        version: 2,
        purpose: RecipePurpose::Investigation,
        route: Route::MaintenanceProgress,
    },
    Registration {
        id: "yugabyte.operational",
        version: 2,
        purpose: RecipePurpose::Baseline,
        route: Route::Operational,
    },
    Registration::snapshot("yugabyte.statement-counters", Recipe::Statements).baseline(),
    Registration::snapshot("yugabyte.statement-definitions", Recipe::Definitions),
    Registration::snapshot("yugabyte.retained-plans", Recipe::Plans),
    Registration::snapshot("yugabyte.settings", Recipe::Schema(SchemaRead::Settings)).baseline(),
    Registration::snapshot("yugabyte.tables", Recipe::Schema(SchemaRead::Tables)).baseline(),
    Registration::snapshot("yugabyte.indexes", Recipe::Schema(SchemaRead::Indexes)).baseline(),
    Registration::snapshot("yugabyte.columns", Recipe::Schema(SchemaRead::Catalog(CatalogDefinitionKind::Columns))),
    Registration::snapshot(
        "yugabyte.foreign-keys",
        Recipe::Schema(SchemaRead::Catalog(CatalogDefinitionKind::ForeignKeys)),
    ),
    Registration::snapshot(
        "yugabyte.check-constraints",
        Recipe::Schema(SchemaRead::Catalog(CatalogDefinitionKind::Checks)),
    ),
    Registration::snapshot("yugabyte.objects", Recipe::Schema(SchemaRead::Catalog(CatalogDefinitionKind::Objects))),
    Registration::snapshot("yugabyte.triggers", Recipe::Schema(SchemaRead::Catalog(CatalogDefinitionKind::Triggers))),
    Registration::snapshot(
        "yugabyte.partitions",
        Recipe::Schema(SchemaRead::Catalog(CatalogDefinitionKind::Partitions)),
    ),
    Registration::snapshot(
        "yugabyte.statistics",
        Recipe::Schema(SchemaRead::Catalog(CatalogDefinitionKind::Statistics)),
    ),
];

pub(crate) fn declarations() -> Vec<RecipeDescriptor> {
    REGISTRATIONS.iter().map(Registration::descriptor).collect()
}

pub(crate) fn open(driver: &YugabyteProvider, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    request.subject.require_database()?;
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
