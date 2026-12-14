//! Admit the operational sample stream and delegate original membership to Protocol.
use super::{CollectionDescription, Result, SourceObservation, TelemetryRecord, valid_key};
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{
    CollectionBudget, NativeReadContext, TelemetryStream,
    capture_history::RecordedRead,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead, OperationalSource},
};

pub type CapturedOperationalRead = CapturedSnapshotRead<CollectionDescription, crate::Observation>;
pub type RecordedOperationalRead = RecordedRead<CapturedOperationalRead>;

impl From<crate::Observation> for TelemetryRecord {
    fn from(row: crate::Observation) -> Self {
        Self::Operational(row)
    }
}

impl CapturedPopulation<crate::Observation> for CollectionDescription {
    type Members<'a> = ();

    fn validate_population<'a>(
        &'a self,
        observations: impl IntoIterator<Item = &'a crate::Observation>,
        complete: bool,
    ) -> Result<()>
    where
        crate::Observation: 'a,
    {
        let Some(header) = self.observation.snapshot() else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if header.dataset.stream() != TelemetryStream::OperationalSamples
            || !header.is_valid()
            || !self.target.is_valid()
            || !self.partition_is_consistent()
            || !self.observation.covers_request()
            || !valid_key(&self.source)
            || header.records > CollectionBudget::upper_limits().max_snapshot_rows
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let retained_scope = match &self.observation {
            SourceObservation::Snapshot { header: None, scope, .. } => scope.as_ref(),
            _ => None,
        };
        let rows = observations.into_iter().map(|row| {
            if !row.is_valid() {
                return Err(culprit_model::locate_error!(invalid()));
            }
            if matches!(row.body, crate::ObservationBody::DeclaredSample(_)) {
                row.require_declared_sample(self)?;
            } else if let Some(scope) = retained_scope {
                super::export::validate_scoped_operational(self, header, scope, row)?;
            }
            Ok((row.source.as_str(), row.key.as_str()))
        });
        culprit_protocol::captured_snapshot::population::validate(&header.sources, complete, rows, None)
            .map_err(|_| culprit_model::locate_error!(invalid()))
    }
}

impl OperationalSource<crate::Observation> for CollectionDescription {
    type NativeDataset = super::NativeDataset;

    fn operational_header(&self) -> Option<&super::StateSnapshotDescription> {
        self.observation.snapshot()
    }

    fn operational_context(&self) -> Result<NativeReadContext> {
        self.snapshot_read_context()
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
