//! Facts projected from an admitted catalog by its caller.

use std::collections::HashMap;

use crate::EngineId;

/// Facts of a catalog column used to check a captured conversion.
pub struct CatalogColumn<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub data_type: &'a str,
}

/// Facts of a catalog index used to qualify the access method and possible keys.
pub struct CatalogIndex<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub enabled: bool,
    pub columns: Vec<&'a str>,
}

/// Each table of the catalog (lower-cased `schema`, `name`) with its enabled indexes.
/// Empty without a catalog of indexes, which would make every table look like it has none.
#[derive(Clone)]
pub struct CatalogTable {
    pub schema: String,
    pub name: String,
    pub indexes: Vec<super::PlanIndexColumns>,
}

/// Catalog and statement evidence, scoped by the caller to this presentation.
/// An empty catalog supplies no table coverage. A listed table can have zero enabled indexes.
pub struct CatalogContext<'a> {
    pub columns: &'a [CatalogColumn<'a>],
    pub tables: &'a [CatalogTable],
    pub partition_parents: &'a HashMap<String, Option<String>>,
    pub table_kinds: &'a HashMap<String, Option<String>>,
    pub logical_rows: Option<&'a HashMap<String, Option<f64>>>,
    pub parallel_settings: Option<(&'a EngineId, &'a [(&'static str, String)])>,
    pub stopped: bool,
}
