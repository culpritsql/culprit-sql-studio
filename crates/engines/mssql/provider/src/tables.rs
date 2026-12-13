pub(crate) use culprit_mssql_knowledge::catalog::reads::tables::*;

#[cfg(test)]
mod full_text {
    mod tests;
}
#[cfg(test)]
mod temporal {
    mod tests;
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;

#[cfg(any(test, feature = "native-test-support"))]
mod native_tests;
#[cfg(any(test, feature = "native-test-support"))]
pub use native_tests::{FullTextFixture, TableRetentionLayout, run_full_text_catalog};
