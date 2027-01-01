//! What the planner knows about the values of each column.
use super::definitions::{Definitions, page, recipe};
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::{recorded, scripted::Answers};
use crate::{
    family::{declared::Recipe, rights::TABLES},
    own_scans::DatabaseAnalysis,
    reads::{
        PostgresDataset,
        declaration::{DeclaredRecipe, PagedRead},
        page::Page,
    },
};
use culprit_protocol::{CatalogDefinitionKind as Kind, DatasetFields, declared_reads::ReadId, saved_scan::ScanUse};

pub struct Statistics;

impl Definitions for Statistics {
    const KIND: Kind = Kind::Statistics;
}

impl DeclaredRecipe for Statistics {
    const RECIPE: Recipe<Self> = recipe(ReadId::new("postgres.statistics"), 1, TABLES);
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        recorded::definitions(Self::KIND)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "column-statistics", "properties": { "average_width": "32" } })
    }
}

impl PagedRead for Statistics {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Statistics;
    const PAGE: Page = page::<Self>();
}
