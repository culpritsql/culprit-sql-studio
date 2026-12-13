//! Bind process-CPU observation rows to the owner's pure CPU interpreters.

use crate::telemetry::*;
use culprit_model::{Result, locate_error};
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop};
use culprit_mssql::resources::instance::report::{ProcessCpuReport, process_cpu as owner};

mod interval;
mod profile;
pub(super) use interval::explain as compare_originals;
pub(super) use profile::explain as explain_profile;

pub fn explain_source(
    source: &CollectionDescription,
    coverage: &StateSourceCoverage,
    observations: &[&crate::Observation],
    read_complete: bool,
) -> Result<ProcessCpuReport> {
    let context = source.snapshot_read_context()?;
    if source.observation.snapshot().is_none_or(|snapshot| {
        snapshot.dataset != SnapshotDataset::Operational || !snapshot.sources.iter().any(|value| value == coverage)
    }) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    owner::explain_source_rows(context, coverage, observations.iter().map(|row| row.cpu_profile_row()), read_complete)
}
