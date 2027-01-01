//! The foreign keys of every table.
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

pub struct ForeignKeys;

impl Definitions for ForeignKeys {
    const KIND: Kind = Kind::ForeignKeys;
}

impl DeclaredRecipe for ForeignKeys {
    const RECIPE: Recipe<Self> = recipe(ReadId::new("postgres.foreign-keys"), 1, OPEN);
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        recorded::definitions(Self::KIND)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "foreign-key", "properties": { "name": "orders_customer_fkey", "ref_table": "customers" } })
    }
}

impl PagedRead for ForeignKeys {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::ForeignKeys;
    const PAGE: Page = page::<Self>();
}
