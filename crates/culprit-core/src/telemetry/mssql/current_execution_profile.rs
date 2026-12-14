//! Bind the owner-defined operator and thread point to its authenticated host activity capture.
use crate::telemetry::{ActivityRequestFocus, CollectionDescription, SourceReadQuestion};
use culprit_mssql_portable::capture::MssqlQuestion;

pub type MssqlCurrentExecutionProfilePoint =
    culprit_mssql::request_work::execution_profile::MssqlCurrentExecutionProfilePoint<ActivityRequestFocus>;

pub fn execution_profile_fits_source(
    point: &MssqlCurrentExecutionProfilePoint,
    source: &CollectionDescription,
) -> bool {
    crate::telemetry::SourceObservation::bound_read_point(
        source,
        SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
    )
    .is_some_and(|(execution, _)| source.target == execution.target && execution == &point.context && point.is_valid())
}

#[cfg(test)]
mod output_rows;
#[cfg(test)]
mod relational_inputs;
#[cfg(test)]
mod tests;
