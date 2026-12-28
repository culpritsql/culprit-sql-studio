//! Admit the operational sample stream and delegate original membership to Protocol.
use super::{CollectionDescription, Result, TelemetryRecord, valid_key};
use crate::retained_synthesis::{collected_evidence::captures_of, collected_resources::KeyedRow};
use culprit_model::{StateSourceCoverage, error_detail::CollectionStop};
use culprit_protocol::{
    CollectionBudget, NativeReadContext, TelemetryStream,
    capture_history::RecordedRead,
    captured_snapshot::{
        CapturedPopulation, CapturedSnapshotRead, HeaderSource, OperationalSource, VerifiedSnapshotRead,
    },
    source_observation::StateRead,
};

pub type CapturedOperationalRead = CapturedSnapshotRead<CollectionDescription, crate::Observation>;
pub type VerifiedOperationalRead = VerifiedSnapshotRead<CollectionDescription, crate::Observation>;
pub type RecordedOperationalRead = RecordedRead<CapturedOperationalRead>;

impl From<crate::Observation> for TelemetryRecord {
    fn from(row: crate::Observation) -> Self {
        Self::Operational(row)
    }
}

impl CollectionDescription {
    /// What a snapshot of this stream declares, if its header holds together.
    fn sources_of(&self, stream: TelemetryStream) -> Result<&[StateSourceCoverage]> {
        let holds = |header: &&super::StateSnapshotDescription| {
            header.dataset.stream() == stream
                && header.is_valid()
                && self.target.is_valid()
                && self.partition_is_consistent()
                && self.observation.covers_request()
                && valid_key(&self.source)
                && header.records <= CollectionBudget::upper_limits().max_snapshot_rows
        };
        let header = self.observation.snapshot().filter(holds);
        header.map(|header| header.sources.as_slice()).ok_or_else(|| culprit_model::locate_error!(invalid()))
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
        let sources = self.sources_of(TelemetryStream::OperationalSamples)?;
        let engine = self.target.engine();
        let rules = captures_of(&engine);
        let rows = observations.into_iter().map(|row| {
            if !row.is_valid_sample_for(&engine) {
                return Err(culprit_model::locate_error!(invalid()));
            }
            super::export::validate_operational(row, self, rules)?;
            Ok((row.source.as_str(), row.key.as_str()))
        });
        culprit_protocol::captured_snapshot::population::validate(sources, complete, rows, None)
            .map_err(|_| culprit_model::locate_error!(invalid()))
    }
}

impl<Row: KeyedRow> CapturedPopulation<Row> for CollectionDescription {
    type Members<'a>
        = ()
    where
        Row: 'a;

    fn validate_population<'a>(&'a self, rows: impl IntoIterator<Item = &'a Row>, complete: bool) -> Result<()>
    where
        Row: 'a,
    {
        let sources = self.sources_of(Row::FAMILY.stream())?;
        let rows = rows.into_iter().map(|row| {
            let key = row.valid_key().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
            Ok((row.source_name(), key))
        });
        culprit_protocol::captured_snapshot::population::validate(sources, complete, rows, None)
            .map_err(|_| culprit_model::locate_error!(invalid()))
    }
}

impl OperationalSource<crate::Observation> for CollectionDescription {}

impl HeaderSource for CollectionDescription {
    type NativeDataset = super::NativeDataset;

    fn operational_header(&self) -> Option<&super::StateSnapshotDescription> {
        self.observation.snapshot()
    }

    fn state_read(&self) -> Option<StateRead<'_, super::SnapshotDataset>> {
        self.observation.state_read()
    }

    fn operational_context(&self) -> Result<NativeReadContext> {
        self.snapshot_read_context()
    }

    fn execution_context(&self) -> Option<&NativeReadContext> {
        self.observation.execution_context()
    }

    fn query_history(&self) -> Option<&culprit_protocol::QueryHistoryDescription> {
        self.query_history()
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
