//! The operator and thread point over the host's own activity focus.
use crate::telemetry::ActivityRequestFocus;

pub type MssqlCurrentExecutionProfilePoint =
    culprit_mssql::request_work::execution_profile::MssqlCurrentExecutionProfilePoint<ActivityRequestFocus>;

#[cfg(test)]
mod output_rows;
#[cfg(test)]
mod relational_inputs;
#[cfg(test)]
mod tests;
