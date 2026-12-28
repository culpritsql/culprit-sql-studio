//! SQL Server's tables and indexes are defined by its catalog alone.

use crate::catalog::{
    interpretation::scan::{CatalogScan, Index, Table},
    presentation::{self, NativeCatalog},
    projection::{MssqlIndexExt, MssqlTableExt},
};
use culprit_check_kit::{
    index_definition::KeyLayout,
    own_catalog::{KeptIndex, KeptTable, OwnCatalog, OwnIndexCatalogJson, OwnTableCatalogJson},
};
use culprit_model::{Result, SourceOutcome, catalog::TableDdlSource, disclosure::SqlDisclosure};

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

    fn project_index_json(
        sources: &[SourceOutcome],
        index: KeptIndex<'_, Self>,
        policy: SqlDisclosure,
    ) -> Result<OwnIndexCatalogJson> {
        let scan = CatalogScan { engine: &crate::ID, sources };
        let kept = index.own.map(|own| Index::from((index.row, own)));
        let native = NativeCatalog::new(sources);
        Ok(OwnIndexCatalogJson {
            persisted_configuration: presentation::index_configuration(scan, kept, policy)?,
            columnstore_configuration: native.columnstore_configuration(index.row, index.own),
        })
    }

    fn project_table_json(
        sources: &[SourceOutcome],
        table: KeptTable<'_, Self>,
        policy: SqlDisclosure,
    ) -> Result<OwnTableCatalogJson> {
        let scan = CatalogScan { engine: &crate::ID, sources };
        let kept = || table.own.map(|own| Table::from((table.row, own)));
        let native = NativeCatalog::new(sources);
        Ok(OwnTableCatalogJson {
            storage_configuration: native.table_configuration(table.own),
            change_data_capture: native.change_data_capture(table.own),
            heap_configuration: presentation::heap_configuration(scan, kept(), policy)?,
            temporal_configuration: presentation::table_temporal(scan, kept(), policy)?,
            full_text: presentation::table_full_text(scan, kept(), policy)?,
        })
    }
}
