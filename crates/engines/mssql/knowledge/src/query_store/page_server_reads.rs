//! Native remote-page statistics never become local-cache misses, elapsed time or physical-member demand.
mod decode;
pub mod report;
use crate::read_sources::query_store::QUERY_STORE;
use culprit_model::{
    EngineId,
    derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation},
    message,
};
use culprit_protocol::{
    QueryHistoryDescription,
    own_remote_reads::{OwnRemoteReads, RuntimeRow},
    redact::SharingGap,
};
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
    const PROPERTY: &str = culprit_protocol::own_remote_reads::PAGE_READS_PROPERTY;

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

/// The page servers of a Hyperscale database. Query Store counts what each plan read from them.
pub struct PageServers;

impl OwnRemoteReads for PageServers {
    const ENGINE: Option<EngineId> = Some(crate::ID);
    const PROPERTY: &'static str = <PageServerReadAvailability as PageServerProperty>::PROPERTY;

    type Statistics = PageServerReadStatistics;
    type Summary = PageServerReadSummary;
    type RequestExplanation = report::PageServerReadExplanation;

    fn knows(history: &QueryHistoryDescription) -> bool {
        declared_availability(Some(history)).is_ok()
    }

    fn fits(row: &super::RuntimeMeasurement, history: Option<&QueryHistoryDescription>) -> bool {
        declared_availability(history).is_ok_and(|declared| {
            declared == row.page_server_reads.as_deref().map(|statistics| statistics.availability)
        })
    }

    /// A native distribution describes one original runtime fragment. Combining fragments
    /// does not establish a representative last execution or a pooled deviation.
    fn summary<Row>(
        rows: &[RuntimeRow<'_, Row, PageServerReadStatistics>],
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

    fn share(summary: &mut PageServerReadSummary) -> bool {
        let is_valid = summary.is_valid();
        if let PageServerReadSummary::NativeFragment { native, .. } = summary {
            *native = None;
        }
        is_valid
    }

    fn withheld(_: &Self::Summary) -> SharingGap {
        SharingGap { source: QUERY_STORE.id, reason: message!("view.page_server_reads.invalid") }
    }

    fn explain_request(pages: &str) -> culprit_model::Result<Self::RequestExplanation> {
        report::explain_request(pages)
    }
}

#[cfg(test)]
mod tests;
