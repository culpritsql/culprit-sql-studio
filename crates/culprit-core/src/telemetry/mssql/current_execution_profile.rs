//! Bind the owner-defined operator and thread point to its authenticated host activity capture.
use super::{CollectionDescription, SnapshotDataset};
use crate::telemetry::NativeDataset;
use crate::telemetry::{ActivityRequestFocus, SnapshotCaptureHeader, SourceObservation, SourceReadQuestion};
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};

pub type MssqlCurrentExecutionProfilePoint =
    culprit_mssql::request_work::execution_profile::MssqlCurrentExecutionProfilePoint<ActivityRequestFocus>;

pub fn execution_profile_fits_source(
    point: &MssqlCurrentExecutionProfilePoint,
    source: &CollectionDescription,
) -> bool {
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::SourceRead(header)),
        scope: Some(_),
    } = &source.observation
    else {
        return false;
    };
    point.is_valid()
        && source.observation.source_read_question()
            == Some(SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile))
        && header.execution.as_ref() == &point.context
        && source.target == point.context.target
        && snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentExecutionProfile))
        && snapshot.records == 1
        && source.source == crate::source_id::CURRENT_EXECUTION_PROFILE
}

#[cfg(test)]
mod output_rows;
#[cfg(test)]
mod relational_inputs;
#[cfg(test)]
mod tests;
