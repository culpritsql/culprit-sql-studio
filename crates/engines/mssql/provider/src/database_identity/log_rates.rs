//! The same selected governance row supplies configuration facts; no additional native read is performed.
use super::*;
use culprit_mssql_knowledge::resources::log_rates::ConfiguredLogRateLimits;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Detail {
    #[default]
    Identity,
    ConfiguredLogRates,
}

pub(crate) use culprit_mssql_knowledge::resources::log_rates::{
    CAPABILITY, CLOCK, COLUMNS, assignment, capability, columns, declaration,
};

pub(crate) fn decode(row: &Rec, context: &Context, clock: &str) -> Result<Option<ConfiguredLogRateLimits>> {
    let Some(incarnation) = &context.incarnation else { return Ok(None) };
    ConfiguredLogRateLimits::decode(row, incarnation, clock).map(Some)
}

#[cfg(test)]
mod tests;
