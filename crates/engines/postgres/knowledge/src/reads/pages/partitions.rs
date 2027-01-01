//! The partitions of every table.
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

pub struct Partitions;

impl Definitions for Partitions {
    const KIND: Kind = Kind::Partitions;
}

impl DeclaredRecipe for Partitions {
    const RECIPE: Recipe<Self> = recipe(ReadId::new("postgres.partitions"), 2, OPEN);
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        recorded::definitions(Self::KIND)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "partition", "properties": { "name": "orders" } })
    }
}

impl PagedRead for Partitions {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Partitions;
    const PAGE: Page = page::<Self>();
}
