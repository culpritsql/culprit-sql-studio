#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::catalog::reads::index_operations::{Layout, decode, select_sql};

#[cfg(test)]
pub(crate) mod targeted {
    pub(crate) use culprit_mssql_knowledge::catalog::reads::index_operations::targeted::*;
}

#[cfg(test)]
mod native_tests;
