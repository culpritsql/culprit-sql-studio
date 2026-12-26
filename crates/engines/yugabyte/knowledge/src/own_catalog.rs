//! How a table is split into tablets decides its definition and what its keys can find.

use crate::{
    catalog_scan::{DocdbIndex, DocdbTable, index_key_layout},
    schema,
};
use culprit_check_kit::{
    index_definition::KeyLayout,
    own_catalog::{KeptIndex, KeptTable, OwnCatalog},
};
use culprit_model::catalog::TableDdlSource;

pub struct Catalog;

impl OwnCatalog for Catalog {
    type Table = DocdbTable;
    type Index = DocdbIndex;

    fn definition_of(table: KeptTable<'_, Self>, primary_key: Option<KeptIndex<'_, Self>>) -> TableDdlSource {
        schema::table_ddl_source(table.own, primary_key.map(|key| (key.row, key.own)))
    }

    fn key_layout(index: KeptIndex<'_, Self>) -> KeyLayout<'_> {
        index_key_layout(&index.row.kind, index.own)
    }

    fn accepts_index(_: Option<KeptTable<'_, Self>>, index: KeptIndex<'_, Self>) -> bool {
        index.own.is_some()
    }
}
