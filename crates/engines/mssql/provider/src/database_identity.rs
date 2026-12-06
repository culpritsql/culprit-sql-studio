//! The logical database qualifies Query Store IDs; physical incarnation and role only guard this acquisition.
use crate::read::{NativeRead, ReadError, invalid_data};
use culprit_model::Result;

pub(crate) mod catalog;
#[cfg(test)]
mod log_rates;

use culprit_mssql_knowledge::database_identity::{DatabaseAuthority, GovernanceProjection, azure_query_detail};

/// Existing collector identity admission stays strict even though ordinary history can retain unknown identity.
#[derive(Debug)]
pub(crate) struct GovernanceRead {
    pub context: DatabaseAuthority,
    pub configured_log_rates: Result<Option<culprit_mssql_knowledge::resources::log_rates::ConfiguredLogRateLimits>>,
}

pub(crate) async fn read_azure(reader: &mut impl NativeRead) -> Result<DatabaseAuthority> {
    Ok(read_azure_detail(reader, GovernanceProjection::Identity).await?.context)
}

pub(crate) async fn read_azure_detail(
    reader: &mut impl NativeRead,
    detail: GovernanceProjection,
) -> Result<GovernanceRead> {
    let rows = reader.query(&azure_query_detail(detail), vec![], 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    let context = DatabaseAuthority::from_governance(row)?;
    let configured_log_rates = if detail == GovernanceProjection::ConfiguredLogRates {
        context.configured_log_rates(row, "configured_log_observed_at")
    } else {
        Ok(None)
    };
    Ok(GovernanceRead { context, configured_log_rates })
}

#[cfg(test)]
mod tests;
