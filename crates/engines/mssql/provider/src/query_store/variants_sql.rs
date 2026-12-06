//! Query-variant relationships are native metadata, never a second runtime population.
use super::catalog_sql;

macro_rules! readable {
    () => {
        "CASE WHEN OBJECT_ID(N'sys.query_store_query_variant') IS NOT NULL THEN CASE WHEN HAS_PERMS_BY_NAME(N'sys.query_store_query_variant',N'OBJECT',N'SELECT')=1 THEN 1 ELSE 2 END WHEN CAST(SERVERPROPERTY('ProductMajorVersion') AS int)<16 AND CAST(SERVERPROPERTY('EngineEdition') AS int) IN(2,3,4) THEN 0 ELSE 2 END"
    };
}
pub(crate) use readable;

pub(crate) use culprit_mssql_knowledge::query_store::variants::Availability;

pub(crate) const COLUMNS: &str = concat!(
    ",v.query_variant_query_id AS family_variant_id,",
    catalog_sql::query_identity_columns!("v.parent_query_id", "parent", "parent_"),
    ",",
    catalog_sql::plan_identity_columns!("dispatcher", "dispatcher_"),
    ",dispatcher.query_id AS dispatcher_query_id"
);
pub(crate) const JOINS: &str = r#"
LEFT JOIN sys.query_store_query_variant v ON v.query_variant_query_id=ids.id
LEFT JOIN sys.query_store_query parent ON parent.query_id=v.parent_query_id
LEFT JOIN sys.query_store_plan dispatcher ON dispatcher.plan_id=v.dispatcher_plan_id"#;

pub(crate) use culprit_mssql_knowledge::query_store::variants::decode;
