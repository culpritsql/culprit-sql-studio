//! Bind the native exported record union to the selected history.
use super::{Result, invalid};
use crate::{evidence::NativeProjection, telemetry::TelemetryRecord};
use culprit_evidence::original_projection::{OriginalProjection, window::populations};
use culprit_model::{identity::NativeIdentity, locate_error};
use culprit_mssql::query_store::page_server_reads::PageServerReadStatistics;

pub(super) type NativeRows<'a> = populations::NativeRows<'a, TelemetryRecord, PageServerReadStatistics>;

pub(super) fn index<'a>(
    capture: &'a dyn OriginalProjection<NativeProjection>,
    requested: Option<&NativeIdentity>,
) -> Result<populations::PopulationIndex<'a, TelemetryRecord, PageServerReadStatistics>> {
    let history = capture.source().query_history().ok_or_else(|| locate_error!(invalid()))?;
    let mut index = populations::PopulationIndex::new(history, requested)?;
    for record in capture.records() {
        let row = record.row();
        match &row.record {
            TelemetryRecord::QueryRuntime(runtime) => index.runtime(row, runtime)?,
            TelemetryRecord::QueryWaits(wait) => index.wait(row, wait)?,
            _ => (),
        }
    }
    Ok(index)
}
