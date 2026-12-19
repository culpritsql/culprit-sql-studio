//! A latest pointer is a cache hint. The report's own provenance still governs every replay.

use super::{ReportSummary, history, private_fs, report_path, report_route, selected_summary_path, storage};
use crate::store::StoredConnection;
use culprit_model::{EngineRefusal, error::Result, identity::NativeIdentity};
use serde::Deserialize;
use std::{io::Read, path::Path};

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
    let Ok(pointer) = history::pointer(&path) else { return Ok(None) };
    if pointer.summary.workload_population.as_ref() != population {
        return Ok(None);
    }
    if let Some(expected) = expected_owner {
        let owner = match pointer.owner {
            Some(owner) => Some(owner),
            None => legacy_owner(&report_path(directory, &pointer.summary.id)?)?,
        };
        if let Some(owner) = owner {
            if !culprit_model::valid_digest(&owner) {
                return Err(EngineRefusal::InvalidSource.into());
            }
            if owner != expected {
                return Ok(None);
            }
        }
    }
    Ok(Some(pointer.summary))
}

/// Before pointers carried an owner, the compact private writer sorted the owner
/// field first. Read only that member when listing, even for multi-megabyte reports.
/// A legacy unowned report remains detached and acquires no authority here.
fn legacy_owner(path: &Path) -> Result<Option<String>> {
    const HEADER_BYTES: u64 = 256;
    let mut prefix = Vec::new();
    private_fs::open_regular(path)
        .and_then(|file| file.take(HEADER_BYTES).read_to_end(&mut prefix))
        .map_err(|error| private_fs::io_error(path, error))?;
    let fields = prefix.trim_ascii_start().strip_prefix(b"{").ok_or(EngineRefusal::InvalidSource)?;
    let mut keys = serde_json::Deserializer::from_slice(fields).into_iter::<String>();
    let key = keys.next().and_then(std::result::Result::ok).ok_or(EngineRefusal::InvalidSource)?;
    if key != storage::OWNER_KEY {
        return Ok(None);
    }
    let value =
        fields[keys.byte_offset()..].trim_ascii_start().strip_prefix(b":").ok_or(EngineRefusal::InvalidSource)?;
    String::deserialize(&mut serde_json::Deserializer::from_slice(value))
        .map(Some)
        .map_err(|_| EngineRefusal::InvalidSource.into())
}
