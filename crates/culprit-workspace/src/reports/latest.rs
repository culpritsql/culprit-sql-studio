//! A latest pointer is a cache hint. The report's own provenance still governs every replay.

use super::{ReportSummary, history, report_route, selected_summary_path};
use crate::store::StoredConnection;
use culprit_model::{EngineRefusal, error::Result, identity::NativeIdentity};
use std::path::Path;

/// Aliases and SSH routes can change without moving the directory. A foreign latest
/// pointer must neither advertise a scan on the card nor prevent the next scan.
pub(crate) fn for_connection(
    directory: &Path,
    row: &StoredConnection,
    window: Option<u32>,
    population: Option<&NativeIdentity>,
) -> Result<Option<ReportSummary>> {
    selected(directory, window, population, Some(&report_route(row)?))
}

pub(super) fn selected(
    directory: &Path,
    window: Option<u32>,
    population: Option<&NativeIdentity>,
    expected_owner: Option<&str>,
) -> Result<Option<ReportSummary>> {
    let path = selected_summary_path(directory, window, population)?;
    let Some(pointer) = history::present(&path, history::pointer(&path))? else { return Ok(None) };
    if pointer.summary.workload_population.as_ref() != population {
        return Ok(None);
    }
    if let Some(expected) = expected_owner {
        let Some(owner) = pointer.owner else { return Ok(None) };
        if !culprit_model::valid_digest(&owner) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        if owner != expected {
            return Ok(None);
        }
    }
    Ok(Some(pointer.summary))
}
