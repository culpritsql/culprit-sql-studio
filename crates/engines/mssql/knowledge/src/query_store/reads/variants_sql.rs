//! Query-variant relationships are native metadata, never a second runtime population.
use super::catalog_sql;

macro_rules! readable {
    () => {
        "CASE WHEN OBJECT_ID(N'sys.query_store_query_variant') IS NOT NULL THEN CASE WHEN HAS_PERMS_BY_NAME(N'sys.query_store_query_variant',N'OBJECT',N'SELECT')=1 THEN 1 ELSE 2 END WHEN CAST(SERVERPROPERTY('ProductMajorVersion') AS int)<16 AND CAST(SERVERPROPERTY('EngineEdition') AS int) IN(2,3,4) THEN 0 ELSE 2 END"
    };
}
pub(super) use readable;

pub use crate::query_store::variants::Availability;

pub const COLUMNS: &str = concat!(
    ",v.query_variant_query_id AS family_variant_id,",
    catalog_sql::query_identity_columns!("v.parent_query_id", "parent", "parent_"),
    ",",
    catalog_sql::plan_identity_columns!("dispatcher", "dispatcher_"),
    ",dispatcher.query_id AS dispatcher_query_id"
);
/// Each ID is the key of its view, so there is one row at most. With plain joins SQL Server expected many more, and asked
/// for up to 26 MB to read 250 texts.
pub const JOINS: &str = r#"
OUTER APPLY (SELECT TOP (1) f.query_variant_query_id,f.parent_query_id,f.dispatcher_plan_id
 FROM sys.query_store_query_variant f WHERE f.query_variant_query_id=ids.id) v
OUTER APPLY (SELECT TOP (1) * FROM sys.query_store_query f WHERE f.query_id=v.parent_query_id) parent
OUTER APPLY (SELECT TOP (1) * FROM sys.query_store_plan f WHERE f.plan_id=v.dispatcher_plan_id) dispatcher"#;

pub use crate::query_store::variants::decode;
