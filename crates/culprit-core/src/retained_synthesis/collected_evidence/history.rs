//! Bind the native record union and query source to Evidence's history reconstruction.
use super::{Result, invalid};
use crate::{
    evidence::NativeRange,
    telemetry::{CollectionDescription, TelemetryRecord},
};
use culprit_evidence::original_projection::window::{
    history::{
        RuntimeRow,
        index::{HistoryDomain, HistoryRow},
    },
    scope::QuerySource,
};
use culprit_model::locate_error;
use culprit_mssql_portable::reports::page_reads::PageServerReadStatistics;

impl HistoryDomain for NativeRange {
    type Pages = PageServerReadStatistics;
    type PlanFacts = culprit_portable_roster::AnyNativePlan;
    type Costs = crate::QueryCosts;
    type PageSummary = culprit_mssql_portable::reports::page_reads::PageServerReadSummary;
    type Wait = crate::WaitStat;

    fn page_summary(
        rows: &[RuntimeRow<'_, TelemetryRecord, Self::Pages>],
        limitations: &mut Vec<culprit_model::derived_diagnosis::CollectedAnalysisLimitation>,
    ) -> Option<Box<Self::PageSummary>> {
        <dyn crate::NativeQueryHistory>::retained_page_summary_for_rows(rows, limitations)
    }

    fn query_source(source: &CollectionDescription) -> Result<Option<QuerySource<'_>>> {
        let Some(history) = source.query_history() else { return Ok(None) };
        if !source.partition_is_consistent() {
            return Err(locate_error!(invalid()));
        }
        Ok(Some(QuerySource { target: &source.target, partition: &source.partition, name: &source.source, history }))
    }

    fn history_row(row: &TelemetryRecord) -> Option<HistoryRow<'_, Self::Pages>> {
        Some(match row {
            TelemetryRecord::QueryDefinition(row) => HistoryRow::Query(row),
            TelemetryRecord::PlanDefinition(row) => HistoryRow::Plan(row),
            TelemetryRecord::QueryRuntime(row) => HistoryRow::Runtime(row),
            TelemetryRecord::QueryWaits(row) => HistoryRow::Wait(row),
            _ => return None,
        })
    }
}
