//! Core binds completed CPU samples to the collected snapshot and its original stream.
use crate::telemetry::CollectionDescription;
use culprit_mssql::resources::{processor::CpuProfileRow, processor_capture::ProcessorRead};

pub fn cpu_profile_header_is_valid(source: &CollectionDescription) -> bool {
    source.matches_processor_read(ProcessorRead::ProcessCpu)
}

impl crate::Observation {
    pub(crate) fn cpu_profile_row(&self) -> culprit_model::Result<CpuProfileRow<'_>> {
        use culprit_model::{error_detail::CollectionStop, locate_error};
        let original = self.observed_sample();
        match &self.body {
            crate::ObservationBody::CounterSet(counters) => CpuProfileRow::from_counters(original, counters),
            crate::ObservationBody::CounterSample(gauge) => CpuProfileRow::from_gauge(original, gauge),
            _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
}

#[cfg(test)]
mod tests;
