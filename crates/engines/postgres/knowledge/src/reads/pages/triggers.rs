//! The triggers of every table.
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

pub struct Triggers;

impl Definitions for Triggers {
    const KIND: Kind = Kind::Triggers;
}

impl DeclaredRecipe for Triggers {
    const RECIPE: Recipe<Self> = recipe(ReadId::new("postgres.triggers"), 1, OPEN);
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        recorded::definitions(Self::KIND)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "trigger", "properties": { "name": "orders_audit" } })
    }
}

impl PagedRead for Triggers {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Triggers;
    const PAGE: Page = page::<Self>();
}
