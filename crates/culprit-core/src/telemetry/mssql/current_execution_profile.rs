//! Bind the owner-defined operator and thread point to its authenticated host activity capture.
use crate::telemetry::{ActivityRequestFocus, CollectionDescription, SourceReadQuestion};
use culprit_mssql_portable::capture::MssqlQuestion;

pub type MssqlCurrentExecutionProfilePoint =
    culprit_mssql::request_work::execution_profile::MssqlCurrentExecutionProfilePoint<ActivityRequestFocus>;

pub fn execution_profile_fits_source(
    point: &MssqlCurrentExecutionProfilePoint,
    source: &CollectionDescription,
) -> bool {
    crate::telemetry::SourceObservation::bound_read_snapshot(
        source,
        SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
    )
    .is_some_and(|(snapshot, header)| {
        snapshot.records == 1
            && source.source == crate::source_id::CURRENT_EXECUTION_PROFILE
            && source.target == point.context.target
            && header.execution.as_ref() == &point.context
            && point.is_valid()
    })
}

#[cfg(test)]
mod output_rows;
#[cfg(test)]
mod relational_inputs;
#[cfg(test)]
mod tests;
