pub(crate) use culprit_mssql_knowledge::catalog::reads::tables::*;

#[cfg(any(test, feature = "native-test-support"))]
mod native_tests;
#[cfg(any(test, feature = "native-test-support"))]
pub use native_tests::{FullTextFixture, TableRetentionLayout, run_full_text_catalog};
