#[cfg(test)]
use culprit_mssql_knowledge::catalog::objects::MssqlCatalogObject;
#[cfg(test)]
use culprit_mssql_knowledge::catalog::{reads::changes::changes, sql::objects as select_sql};

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;

#[cfg(test)]
pub(crate) mod tests;
