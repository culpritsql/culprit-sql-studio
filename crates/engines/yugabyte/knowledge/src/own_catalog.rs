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

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::ScanFixture;

    #[test]
    fn applying_an_index_to_another_table_requires_its_docdb_layout() {
        let fixture = ScanFixture::of(&culprit_yugabyte_portable::PROFILE)
            .index("orders", "by_store", &["store_id"], |_| {})
            .admit();
        let row = &fixture.base().fields().indexes[0];
        let layout = DocdbIndex { hash_columns: vec!["store_id".into()], tablets: Some(5) };
        assert!(Catalog::accepts_index(None, KeptIndex::<Catalog> { row, own: Some(&layout) }));
        assert!(!Catalog::accepts_index(None, KeptIndex::<Catalog> { row, own: None }));
    }
}
