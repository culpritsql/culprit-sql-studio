//! The columns and keys that every catalog has describe the trial engine's tables and indexes completely.

use culprit_check_kit::{
    index_definition::KeyLayout,
    own_catalog::{KeptIndex, KeptTable, OwnCatalog},
};
use culprit_model::catalog::TableDdlSource;
use std::convert::Infallible;

pub struct Catalog;

impl OwnCatalog for Catalog {
    type Table = Infallible;
    type Index = Infallible;

    fn definition_of(_: KeptTable<'_, Self>, _: Option<KeptIndex<'_, Self>>) -> TableDdlSource {
        TableDdlSource::catalog()
    }

    fn key_layout(_: KeptIndex<'_, Self>) -> KeyLayout<'_> {
        KeyLayout::Ordered
    }

    fn accepts_index(_: Option<KeptTable<'_, Self>>, _: KeptIndex<'_, Self>) -> bool {
        true
    }
}
