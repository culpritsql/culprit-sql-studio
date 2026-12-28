//! What an engine's own storage means for the definition of a table and for the keys of an index.
//!
//! The host keeps the shared row of a table or an index together with what only its own engine knows about it.

use crate::index_definition::KeyLayout;
use culprit_model::{
    Result, SourceOutcome,
    catalog::{IndexStat, TableDdlSource, TableStat},
    disclosure::SqlDisclosure,
};
use serde_json::Value;

pub struct Kept<'a, Row, Own> {
    pub row: &'a Row,
    /// `None` if the read brought nothing of the engine's own.
    pub own: Option<&'a Own>,
}

pub type KeptTable<'a, Own> = Kept<'a, TableStat, <Own as OwnCatalog>::Table>;
pub type KeptIndex<'a, Own> = Kept<'a, IndexStat, <Own as OwnCatalog>::Index>;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct OwnIndexCatalogJson {
    pub persisted_configuration: Option<Value>,
    pub columnstore_configuration: Option<Value>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct OwnTableCatalogJson {
    pub storage_configuration: Option<Value>,
    pub change_data_capture: Option<Value>,
    pub heap_configuration: Option<Value>,
    pub temporal_configuration: Option<Value>,
    pub full_text: Option<Value>,
}

/// Every engine answers all of it, also if its tables and indexes are like any other's.
pub trait OwnCatalog: Sized + 'static {
    type Table: 'static;
    type Index: 'static;
    /// Where the statement that creates this table comes from.
    fn definition_of(table: KeptTable<'_, Self>, primary_key: Option<KeptIndex<'_, Self>>) -> TableDdlSource;
    /// What the order of the key columns says about a search.
    fn key_layout(index: KeptIndex<'_, Self>) -> KeyLayout<'_>;
    /// Whether the table of one database can get this index of another one. `None` is a table that the first lacks.
    fn accepts_index(table: Option<KeptTable<'_, Self>>, index: KeptIndex<'_, Self>) -> bool;

    /// Engine-owned persisted and columnstore index configuration JSON fields, if any.
    fn project_index_json(
        sources: &[SourceOutcome],
        index: KeptIndex<'_, Self>,
        policy: SqlDisclosure,
    ) -> Result<OwnIndexCatalogJson> {
        let _ = (sources, index, policy);
        Ok(OwnIndexCatalogJson::default())
    }

    /// Engine-owned storage, CDC, heap, temporal, and full-text table catalog JSON fields, if any.
    fn project_table_json(
        sources: &[SourceOutcome],
        table: KeptTable<'_, Self>,
        policy: SqlDisclosure,
    ) -> Result<OwnTableCatalogJson> {
        let _ = (sources, table, policy);
        Ok(OwnTableCatalogJson::default())
    }
}
