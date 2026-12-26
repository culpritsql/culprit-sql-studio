//! Concrete union binding for the SQL Server managed-instance history source.
use super::CollectionDescription;
use culprit_model::Result;
use culprit_mssql::resources::managed_instance::{
    MssqlManagedInstanceResourceSample, ResourceIntervals, recorded_history,
};
use culprit_protocol::{
    capture_history::RecordedRead,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
};

pub type CapturedManagedInstanceResourceRead =
    CapturedSnapshotRead<CollectionDescription, MssqlManagedInstanceResourceSample>;

impl CapturedPopulation<MssqlManagedInstanceResourceSample> for CollectionDescription {
    type Members<'a> = ResourceIntervals<'a>;

    fn validate_population<'a>(
        &'a self,
        rows: impl IntoIterator<Item = &'a MssqlManagedInstanceResourceSample>,
        complete: bool,
    ) -> Result<Self::Members<'a>>
    where
        MssqlManagedInstanceResourceSample: 'a,
    {
        recorded_history(self)?.intervals(rows, complete)
    }
}

/// A single explicitly selected history original, or complete withdrawal of that original when sharing.
pub type RecordedManagedInstanceResourceRead = RecordedRead<CapturedManagedInstanceResourceRead>;

#[cfg(test)]
mod tests;
