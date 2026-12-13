#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::catalog::reads::full_text_populations::*;

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub mod fixture;
#[cfg(test)]
pub(crate) mod tests;
