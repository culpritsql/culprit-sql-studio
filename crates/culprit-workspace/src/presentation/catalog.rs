//! Public native catalog fields attached to the selected table or index after owner admission.
mod mssql;

pub(crate) use mssql::full_text_fields;
pub use mssql::{NativeCatalog, table_full_text, table_temporal};
