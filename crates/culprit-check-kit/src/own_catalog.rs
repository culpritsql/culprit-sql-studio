//! What an engine's own storage means for the definition of a table and for the keys of an index.
//!
//! The host keeps the shared row of a table or an index together with what only its own engine knows about it.

use crate::index_definition::KeyLayout;
use culprit_model::catalog::{IndexStat, TableDdlSource, TableStat};

pub struct Kept<'a, Row, Own> {
    pub row: &'a Row,
    /// `None` if the read brought nothing of the engine's own.
    pub own: Option<&'a Own>,
}

pub type KeptTable<'a, Own> = Kept<'a, TableStat, <Own as OwnCatalog>::Table>;
pub type KeptIndex<'a, Own> = Kept<'a, IndexStat, <Own as OwnCatalog>::Index>;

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
}
