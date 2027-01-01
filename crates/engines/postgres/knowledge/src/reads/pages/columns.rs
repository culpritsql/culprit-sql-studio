//! The columns of every table.
use super::definitions::{Definitions, page, recipe};
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::{recorded, scripted::Answers};
use crate::{
    family::{declared::Recipe, rights::OPEN},
    own_scans::DatabaseAnalysis,
    reads::{
        PostgresDataset,
        declaration::{DeclaredRecipe, PagedRead},
        page::Page,
    },
};
use culprit_protocol::{CatalogDefinitionKind as Kind, DatasetFields, declared_reads::ReadId, saved_scan::ScanUse};

pub struct Columns;

impl Definitions for Columns {
    const KIND: Kind = Kind::Columns;
}

impl DeclaredRecipe for Columns {
    const RECIPE: Recipe<Self> = recipe(ReadId::new("postgres.columns"), 1, OPEN);
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        recorded::definitions(Self::KIND)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "column", "properties": { "column_name": "note", "data_type": "text" } })
    }
}

impl PagedRead for Columns {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Columns;
    const PAGE: Page = page::<Self>();
}
