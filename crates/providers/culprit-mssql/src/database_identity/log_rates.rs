//! The same selected governance row supplies configuration facts; no additional native read is performed.
use super::*;
use culprit_core::telemetry::ConfiguredLogRateLimits;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Detail {
    #[default]
    Identity,
    ConfiguredLogRates,
}

use culprit_mssql_knowledge::resources::log_rates::LogRatePoint;
pub(crate) use culprit_mssql_knowledge::resources::log_rates::{
    CAPABILITY, CLOCK, COLUMNS, assignment, capability, columns, declaration,
};

pub(crate) fn decode(row: &Rec, context: &Context, clock: &str) -> Result<Option<ConfiguredLogRateLimits>> {
    let Some(incarnation) = &context.incarnation else { return Ok(None) };
    let native = LogRatePoint::decode(row, clock)?;
    let point = ConfiguredLogRateLimits {
        observed_at: native.observed_at.map(|at| culprit_core::telemetry::canonical_time(at.as_str())).transpose()?,
        database_id: native.database_id.to_string(),
        database_incarnation: incarnation.clone(),
        workload_group_id: native.group_id.map(|id| id.to_string()),
        workload_group_bytes_per_second: native.workload_group.map(|value| value.to_string()),
        resource_pool_bytes_per_second: native.resource_pool.map(|value| value.to_string()),
        instance_bytes_per_second: native.instance.map(|value| value.to_string()),
    };
    point.is_valid().then_some(Some(point)).ok_or_else(invalid_data)
}

#[cfg(test)]
mod tests;
