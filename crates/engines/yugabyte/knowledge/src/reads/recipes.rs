//! Every YSQL telemetry source has one declaration, shared by listing, admission and dispatch.
use super::{activity, progress};
use crate::paged_capture::{PageRead as Recipe, SchemaRead};
use culprit_protocol::{CatalogDefinitionKind, CollectionBudget, RecipePurpose};

#[derive(Clone, Copy)]
pub enum Route {
    Activity,
    MaintenanceProgress,
    Operational,
    Snapshot(Recipe),
}

impl Route {
    fn bounded_budget(self, requested: &CollectionBudget) -> CollectionBudget {
        match self {
            Self::Activity => activity::bounded_budget(requested),
            Self::MaintenanceProgress => progress::bounded_budget(requested),
            Self::Operational | Self::Snapshot(_) => requested.clone(),
        }
    }
}

pub struct Registration {
    pub id: &'static str,
    pub version: u32,
    pub purpose: RecipePurpose,
    pub route: Route,
}
impl Registration {
    const fn snapshot(id: &'static str, recipe: Recipe) -> Self {
        Self { id, version: 1, purpose: RecipePurpose::Investigation, route: Route::Snapshot(recipe) }
    }
    const fn baseline(mut self) -> Self {
        self.purpose = RecipePurpose::Baseline;
        self
    }
    pub fn native_budget(&self) -> CollectionBudget {
        self.route.bounded_budget(&CollectionBudget::upper_limits())
    }
}

pub const REGISTRATIONS: &[Registration] = &[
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
