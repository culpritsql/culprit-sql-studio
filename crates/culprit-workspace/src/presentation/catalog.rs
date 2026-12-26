//! Public native catalog fields attached to the selected table or index after owner admission.
mod mssql;

pub use mssql::{NativeCatalog, table_full_text, table_temporal};
