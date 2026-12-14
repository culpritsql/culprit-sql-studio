//! A selected resource-history original retains the native bounded-source membership.
use super::{CollectionDescription, SourceObservation};
use culprit_model::error::{Error, Result};
use culprit_mssql::resources::managed_instance::{
    MssqlManagedInstanceResourceHistory, MssqlManagedInstanceResourceSample,
};
use culprit_protocol::{
    CollectionStop, SampleHistoryHeader,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
};

impl CollectionDescription {
    pub(crate) fn managed_instance_history(&self) -> Result<&MssqlManagedInstanceResourceHistory> {
        let SourceObservation::SampleHistory {
            header: SampleHistoryHeader::BoundedSource { .. },
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlManagedInstanceResourcesScope(history))),
        } = &self.observation
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        self.partition_is_consistent()
            .then_some(history.as_ref())
            .ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
}

pub type CapturedManagedInstanceResourceRead =
    CapturedSnapshotRead<CollectionDescription, MssqlManagedInstanceResourceSample>;

impl CapturedPopulation<MssqlManagedInstanceResourceSample> for CollectionDescription {
    type Members<'a> = &'a MssqlManagedInstanceResourceHistory;

    fn validate_population<'a>(
        &'a self,
        rows: impl IntoIterator<Item = &'a MssqlManagedInstanceResourceSample>,
        complete: bool,
    ) -> Result<&'a MssqlManagedInstanceResourceHistory>
    where
        MssqlManagedInstanceResourceSample: 'a,
    {
        let history = self.managed_instance_history()?;
        history.validate_rows(rows, complete)?;
        Ok(history)
    }
}

/// A single explicitly selected history original, or complete withdrawal of that original when sharing.
pub type RecordedManagedInstanceResourceRead =
    culprit_protocol::capture_history::RecordedRead<CapturedManagedInstanceResourceRead>;
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
