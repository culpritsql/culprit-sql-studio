//! Admit the operational sample stream and delegate original membership to Protocol.
use super::{CollectionDescription, Result, TelemetryRecord, valid_key};
use crate::retained_synthesis::collected_evidence::captures_of;
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{
    CollectionBudget, NativeReadContext, TelemetryStream,
    capture_history::RecordedRead,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead, OperationalSource, VerifiedSnapshotRead},
};

pub type CapturedOperationalRead = CapturedSnapshotRead<CollectionDescription, crate::Observation>;
pub type VerifiedOperationalRead = VerifiedSnapshotRead<CollectionDescription, crate::Observation>;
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
        let engine = self.target.engine();
        let samples = crate::engines::native_spec_for_id(&engine).samples();
        let rules = captures_of(&engine);
        let rows = observations.into_iter().map(|row| {
            if !row.is_valid_sample_for(&engine, samples) {
                return Err(culprit_model::locate_error!(invalid()));
            }
            if matches!(row.body, crate::ObservationBody::DeclaredSample(_)) {
                crate::retained_synthesis::collected_evidence::native_operations::check_declared_sample(self, row)?;
            } else {
                super::export::validate_operational(row, self, rules)?;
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
