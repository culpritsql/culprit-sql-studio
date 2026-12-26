//! Bind CPU-profile observation rows to the owner's pure multi-population interpreter.

use crate::telemetry::*;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::{
    instance::report::{ProcessCpuReport, process_cpu::profile::explain_rows},
    processor_capture::ProcessorRead,
    sample::ResourceSample,
};

pub(super) fn explain_profile<'a>(
    source: &CollectionDescription,
    observations: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
) -> Result<ProcessCpuReport> {
    if !ProcessorRead::ProcessCpu.matches_source(source) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let context = source.snapshot_read_context()?;
    explain_rows(context, &header.sources, observations.into_iter().map(ResourceSample::cpu_profile_row), read_complete)
}
