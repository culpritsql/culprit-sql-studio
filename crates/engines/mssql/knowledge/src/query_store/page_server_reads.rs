//! Native remote-page statistics never become local-cache misses, elapsed time or physical-member demand.
mod decode;
pub mod report;
use culprit_model::{
    derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation},
    runtime_measurement::RuntimeMeasurement,
};
use culprit_protocol::ExportedRecord;
pub use decode::{decode, decode_availability, decode_summary};

use culprit_mssql_portable::reports::page_reads::{
    PageServerReadAvailability, PageServerReadStatistics, PageServerReadSummary,
};
pub trait PageServerProperty: Sized {
    const PROPERTY: &'static str;
    fn native_property(self) -> &'static str;
    fn from_native_property(value: &str) -> Option<Self>;
}

impl PageServerProperty for PageServerReadAvailability {
    const PROPERTY: &str = "page_server_reads";

    fn native_property(self) -> &'static str {
        match self {
            Self::Available => "native_hyperscale_statistics",
            Self::NotApplicable => "not_applicable",
            Self::Unavailable => "native_columns_unavailable",
            Self::Unknown => "availability_unknown",
        }
    }
    fn from_native_property(value: &str) -> Option<Self> {
        [Self::Available, Self::NotApplicable, Self::Unavailable, Self::Unknown]
            .into_iter()
            .find(|availability| availability.native_property() == value)
    }
}

/// Unknown declarations are rejected even when a fragment contains no page-server statistics.
pub fn declared_availability(
    history: Option<&culprit_protocol::QueryHistoryDescription>,
) -> culprit_model::Result<Option<PageServerReadAvailability>> {
    history
        .and_then(|history| history.native_properties.get(PageServerReadAvailability::PROPERTY))
        .map(|value| {
            PageServerReadAvailability::from_native_property(value)
                .ok_or_else(|| culprit_model::locate_error!(report::invalid()))
        })
        .transpose()
}

pub fn matches_declaration(
    row: &super::RuntimeMeasurement,
    history: Option<&culprit_protocol::QueryHistoryDescription>,
) -> bool {
    declared_availability(history)
        .is_ok_and(|declared| declared == row.page_server_reads.as_deref().map(|statistics| statistics.availability))
}

/// A native distribution describes one original runtime fragment. Combining fragments
/// does not establish a representative last execution or a pooled deviation.
pub fn retained_summary<Row>(
    rows: &[(&ExportedRecord<Row>, &RuntimeMeasurement<PageServerReadStatistics>)],
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> Option<Box<PageServerReadSummary>> {
    if !rows.iter().any(|(_, row)| row.page_server_reads.is_some()) {
        return None;
    }
    if let [(_, row)] = rows {
        let summary = PageServerReadSummary::NativeFragment {
            native: Some(row.key.native.clone()),
            executions: row.executions.into(),
            statistics: row.page_server_reads.clone()?,
        };
        if summary.is_valid() {
            return Some(Box::new(summary));
        }
    }
    limitations.push(CollectedAnalysisLimitation::of_row(
        rows.first().and_then(|(record, _)| record.record_id.clone()),
        CollectedAnalysisLimit::MetricNotProjected,
    ));
    None
}

#[cfg(test)]
mod tests;
