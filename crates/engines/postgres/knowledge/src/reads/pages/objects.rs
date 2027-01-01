//! The tables, views and indexes of a database.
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
use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_protocol::{CatalogDefinitionKind as Kind, DatasetFields, declared_reads::ReadId, saved_scan::ScanUse};

pub struct Objects;

impl Definitions for Objects {
    const KIND: Kind = Kind::Objects;
}

impl DeclaredRecipe for Objects {
    const RECIPE: Recipe<Self> = recipe(ReadId::new("postgres.objects"), 2, OPEN);
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        recorded::definitions(Self::KIND)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "relation", "properties": { "name": "orders" } })
    }
}

impl PagedRead for Objects {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Objects;
    const PAGE: Page = page::<Self>();
}
