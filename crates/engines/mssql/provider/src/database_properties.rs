pub(crate) use culprit_mssql_knowledge::catalog::reads::database_properties::*;

#[cfg(test)]
mod replica_role {
    use culprit_mssql_knowledge::catalog::reads::database_properties::replica_role::*;
    mod tests;
}
#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod native_tests;
