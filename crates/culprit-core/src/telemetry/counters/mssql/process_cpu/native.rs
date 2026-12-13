//! Core binds completed CPU samples to the collected snapshot and its original stream.
use crate::telemetry::NativeDataset;
use crate::telemetry::{CollectionDescription, SnapshotDataset};
use culprit_mssql::resources::{
    processor::{CpuProfileRow, CpuSample},
    processor_capture::ProcessorRead,
};

pub fn cpu_profile_header_is_valid(source: &CollectionDescription) -> bool {
    let Some(snapshot) = source.observation.snapshot() else { return false };
    let read = ProcessorRead::ProcessCpu;
    source.source == read.source()
        && snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(read.dataset()))
        && snapshot.is_valid()
        && read.accepts_population(&source.target, &source.partition, &snapshot.sources)
}

impl crate::Observation {
    pub(crate) fn cpu_profile_row(&self) -> culprit_model::Result<CpuProfileRow<'_>> {
        use culprit_model::{error_detail::CollectionStop, locate_error};
        if !self.is_valid() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let sample = match &self.body {
            crate::ObservationBody::CounterSet(counters) => CpuSample::Counters(counters),
            crate::ObservationBody::CounterSample(gauge) => CpuSample::Gauge(gauge),
            _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
        };
        Ok(CpuProfileRow { source: &self.source, key: &self.key, sample })
    }
}

pub fn cpu_profile_observation_fits(row: &crate::Observation, source: &CollectionDescription) -> bool {
    cpu_profile_header_is_valid(source)
        && source.snapshot_read_context().is_ok_and(|context| row.cpu_profile_row().is_ok_and(|row| row.fits(&context)))
}

#[cfg(test)]
mod tests;
