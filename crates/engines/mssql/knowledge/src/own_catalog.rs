//! SQL Server's tables and indexes are defined by its catalog alone.

use crate::catalog::projection::{MssqlIndexExt, MssqlTableExt};
use culprit_check_kit::{
    index_definition::KeyLayout,
    own_catalog::{KeptIndex, KeptTable, OwnCatalog},
};
use culprit_model::catalog::TableDdlSource;

pub struct Catalog;

impl OwnCatalog for Catalog {
    type Table = MssqlTableExt;
    type Index = MssqlIndexExt;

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
