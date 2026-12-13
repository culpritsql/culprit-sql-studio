pub(crate) use culprit_mssql_knowledge::database_identity::read_azure;

#[cfg(test)]
use crate::read::ReadError;
#[cfg(test)]
use culprit_mssql_knowledge::database_identity::{
    DatabaseAuthority, GovernanceProjection, azure_query_detail, read_azure_detail,
};
#[cfg(test)]
mod log_rates;
#[cfg(test)]
mod tests;
