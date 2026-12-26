//! What an engine declares about tables, indexes and settings that were saved apart from each other. The evidence layer
//! decides with it which of them belong together.
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub struct CatalogPolicy {
    /// Without an incarnation, only a read of the same server process is certainly of the same database.
    pub requires_local_owner_without_incarnation: bool,
    /// Every node has the same tables and indexes, so those of the whole cluster fit what one node counted.
    pub shares_cluster_catalog: bool,
    /// The numbers in a saved row. `None` if the server gives its databases and tables none, or no saved row has them.
    pub numbers: Option<for<'a> fn(SavedObject<'a>) -> SavedNumbers<'a>>,
    /// The table that a saved row is about, named the way the engine's lists name the tables that were gone when the read
    /// ended. `None` for an engine that doesn't read its lists in parts.
    pub listed_table: Option<for<'a> fn(SavedObject<'a>) -> Option<&'a str>>,
}

impl CatalogPolicy {
    /// For an engine that saves no catalog, and for one that Culprit has no code for.
    pub const NOTHING_SAVED: Self = Self {
        requires_local_owner_without_incarnation: false,
        shares_cluster_catalog: false,
        numbers: None,
        listed_table: None,
    };
}

/// What a saved row says about the object it describes.
#[derive(Clone, Copy)]
pub struct SavedObject<'a> {
    pub id: &'a str,
    pub qualifiers: &'a BTreeMap<String, String>,
    /// `None` for a row that describes no object of the catalog, such as the counters of a statement.
    pub properties: Option<&'a BTreeMap<String, String>>,
}

/// The numbers under which the server knows the database and the tables of a row. Whatever is dropped and created again
/// under the same name gets another number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SavedNumbers<'a> {
    pub database: Option<&'a str>,
    pub table: Option<TableNumber<'a>>,
    /// The table that a foreign key refers to.
    pub referenced: Option<TableNumber<'a>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableNumber<'a> {
    pub schema: &'a str,
    pub name: &'a str,
    pub number: &'a str,
}
