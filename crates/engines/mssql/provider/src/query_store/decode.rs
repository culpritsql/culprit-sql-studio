#[cfg(test)]
use crate::read::integer;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::identity::plan_identity;
pub(crate) use culprit_mssql_knowledge::query_store::identity::query_identity;

#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use culprit_model::runtime_measurement::StatementReferences;
#[cfg(test)]
use culprit_mssql_knowledge::query_store::fragment::QueryStoreFragment;
#[cfg(test)]
use culprit_mssql_knowledge::row::required_nonnegative_number as number;
#[cfg(test)]
use culprit_protocol::TelemetryStream;

#[cfg(test)]
mod tests;
