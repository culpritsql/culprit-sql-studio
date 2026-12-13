#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::catalog::reads::triggers::*;

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;
