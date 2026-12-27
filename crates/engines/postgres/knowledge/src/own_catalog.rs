//! An extension can keep a table in many parts, which changes how it's defined and which unique keys it takes.

use crate::timescale::{self, HypertableStorage};
use culprit_check_kit::{
    index_definition::KeyLayout,
    own_catalog::{KeptIndex, KeptTable, OwnCatalog},
};
use culprit_model::catalog::TableDdlSource;
use std::convert::Infallible;

pub struct Catalog;

impl OwnCatalog for Catalog {
    type Table = HypertableStorage;
    type Index = Infallible;

    fn definition_of(table: KeptTable<'_, Self>, _: Option<KeptIndex<'_, Self>>) -> TableDdlSource {
        timescale::table_ddl_source(table.row.kind.as_deref())
    }

    fn key_layout(_: KeptIndex<'_, Self>) -> KeyLayout<'_> {
        KeyLayout::Ordered
    }

    fn accepts_index(table: Option<KeptTable<'_, Self>>, index: KeptIndex<'_, Self>) -> bool {
        timescale::permits_drift_index(
            table.as_ref().and_then(|table| table.row.kind.as_deref()),
            table.and_then(|table| table.own),
            index.row.is_unique,
            &index.row.key_names(),
        )
    }
}
