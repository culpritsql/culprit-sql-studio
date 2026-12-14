//! Core binds completed CPU samples to the collected snapshot and its original stream.
use crate::telemetry::CollectionDescription;
use culprit_mssql::resources::processor_capture::ProcessorRead;

pub fn cpu_profile_header_is_valid(source: &CollectionDescription) -> bool {
    source.matches_processor_read(ProcessorRead::ProcessCpu)
}

#[cfg(test)]
mod tests;
