//! A statement link preserves the independently captured definition, namespace and payload availability.
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql::query_store::statement_report::{
    QueryStoreDefinitionNamespace, QueryStoreDefinitionRead, QueryStoreStatementBinding, QueryStoreStatementExplanation,
};
