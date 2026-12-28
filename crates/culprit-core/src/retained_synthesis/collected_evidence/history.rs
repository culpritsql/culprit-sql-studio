//! Bind the native record union and query source to Evidence's history reconstruction.
use super::{Result, invalid};
use crate::{
    engines::remote_reads::RemoteReadStatistics,
    evidence::NativeRange,
    telemetry::{CollectionDescription, TelemetryRecord},
};
use culprit_evidence::original_projection::window::{
    history::index::{HistoryDomain, HistoryRow, HistorySource},
    scope::QuerySource,
};
use culprit_model::locate_error;

impl HistorySource for NativeRange {
    fn query_source(source: &CollectionDescription) -> Result<Option<QuerySource<'_>>> {
        let Some(history) = source.query_history() else { return Ok(None) };
        if !source.partition_is_consistent() {
            return Err(locate_error!(invalid()));
        }
        Ok(Some(QuerySource { target: &source.target, partition: &source.partition, name: &source.source, history }))
    }
}

impl HistoryDomain for NativeRange {
    type RemoteReads = crate::engines::remote_reads::RemoteReads;
    type PlanFacts = culprit_portable_roster::AnyNativePlan;
    type Costs = crate::QueryCosts;
    type Wait = crate::WaitStat;

    fn history_row(row: &TelemetryRecord) -> Option<HistoryRow<'_, RemoteReadStatistics>> {
        Some(match row {
            TelemetryRecord::QueryDefinition(row) => HistoryRow::Query(row),
            TelemetryRecord::PlanDefinition(row) => HistoryRow::Plan(row),
            TelemetryRecord::QueryRuntime(row) => HistoryRow::Runtime(row),
            TelemetryRecord::QueryWaits(row) => HistoryRow::Wait(row),
            _ => return None,
        })
    }
}
