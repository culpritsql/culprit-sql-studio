//! Bind NUMA-node observation rows to the owner's pure population interpreter.
use super::{CollectionDescription, Result, numa_node_header_is_valid};
use culprit_model::error_detail::CollectionStop;
use culprit_model::locate_error;
use culprit_mssql::resources::instance::report::{InstanceResourceReport, numa_nodes as owner};

pub(super) fn explain_source(
    source: &CollectionDescription,
    rows: &[crate::Observation],
    complete: bool,
) -> Result<InstanceResourceReport> {
    if !numa_node_header_is_valid(source) || rows.iter().any(|row| !row.is_valid()) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let mut samples = Vec::with_capacity(rows.len());
    for row in rows {
        let crate::ObservationBody::CounterSet(sample) = &row.body else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };
        samples.push((row.source.as_str(), sample.as_ref()));
    }
    owner::explain_populations(source.snapshot_read_context()?, &header.sources, &samples, header.records, complete)
}
