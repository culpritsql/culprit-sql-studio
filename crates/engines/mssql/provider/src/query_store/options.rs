//! Query Store option fields and the native bounded projection.
use culprit_mssql_knowledge::query_store::options;
pub(crate) use options::fields;

pub(super) fn query(context_columns: &str, execution_parameters: &str) -> String {
    options::query(
        context_columns,
        execution_parameters,
        super::layout::columns!(),
        crate::statement_origin::monitoring_batch,
    )
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod native_tests;
