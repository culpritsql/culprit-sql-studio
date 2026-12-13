//! Bind CPU-profile observation rows to the owner's pure multi-population interpreter.

use crate::telemetry::*;
use culprit_model::coverage::SourceState;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::instance::report::{
    ProcessCpuReport,
    process_cpu::profile::{CpuProfileRow, explain_rows},
};

pub(crate) fn explain(
    source: &CollectionDescription,
    observations: &[crate::Observation],
    read_complete: bool,
) -> Result<ProcessCpuReport> {
    if !cpu_profile_header_is_valid(source) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let context = source.snapshot_read_context()?;
    let mut keys = std::collections::BTreeSet::new();
    let mut rows = Vec::with_capacity(observations.len());
    for row in observations {
        if !cpu_profile_observation_fits(row, source) || !keys.insert((row.source.as_str(), row.key.as_str())) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let coverage = header
            .sources
            .iter()
            .find(|coverage| coverage.source == row.source)
            .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        if !matches!(coverage.state, SourceState::Collected | SourceState::Partial) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let sample = match &row.body {
            crate::ObservationBody::CounterSet(sample) => Some(sample.as_ref()),
            _ => None,
        };
        rows.push(CpuProfileRow { source: row.source.as_str(), key: row.key.as_str(), sample });
    }
    explain_rows(context, &header.sources, &rows, read_complete)
}
