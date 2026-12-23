#[cfg(test)]
use culprit_mssql_knowledge::catalog::reads::index_operations::application;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::catalog::reads::index_operations::{Layout, decode, select_sql};

#[cfg(test)]
pub(crate) mod targeted {
    pub(crate) use culprit_mssql_knowledge::catalog::reads::index_operations::targeted::*;
    pub(crate) mod tests;
}

#[cfg(test)]
mod native_tests;

#[cfg(test)]
pub(crate) mod tests;
