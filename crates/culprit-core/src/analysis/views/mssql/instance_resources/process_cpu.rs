//! Bind process-CPU observation rows to the owner's pure CPU interpreters.

use culprit_mssql::resources::processor::MSSQL_PROCESS_CPU_KIND;

use crate::{SnapshotDraft as Snapshot, telemetry::*};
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
    let mut samples = Vec::new();
    for row in observations {
        if row.source != coverage.source || !row.is_valid() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        match &row.body {
            crate::ObservationBody::CounterSet(sample) => samples.push(sample.as_ref()),
            crate::ObservationBody::CounterSample(_) => (),
            _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
    owner::explain_source_samples(context, coverage, &samples, observations.len(), read_complete)
}

pub(super) fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<ProcessCpuReport>> {
    let samples = snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.native.resource_counters.as_deref())
        .unwrap_or_default()
        .iter()
        .filter(|sample| sample.identity.qualifiers.get("kind").map(String::as_str) == Some(MSSQL_PROCESS_CPU_KIND))
        .collect::<Vec<_>>();
    let source = snapshot.sources.iter().find(|source| source.source == crate::source_id::PROCESSOR_TOPOLOGY);
    if samples.is_empty() && source.is_none() {
        return Ok(None);
    }
    if snapshot.server.engine != culprit_portable_roster::engine_ids::MSSQL {
        return if samples.is_empty() { Ok(None) } else { Err(locate_error!(CollectionStop::InvalidPage.error())) };
    }
    owner::explain_snapshot_samples(&samples, source).map(Some)
}
