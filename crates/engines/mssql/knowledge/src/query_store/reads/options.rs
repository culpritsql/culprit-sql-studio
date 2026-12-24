//! Query Store option fields and the native bounded projection.
use crate::query_store::options;
pub use options::fields;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub fn query(context_columns: &str, execution_parameters: &str) -> String {
    options::query(
        context_columns,
        execution_parameters,
        super::layout::columns!(),
        crate::statement_origin::monitoring_batch,
    )
}

#[cfg(test)]
mod tests;
