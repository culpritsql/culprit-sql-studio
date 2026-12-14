//! Close the protocol's query fragments over the installed runtime payload and source envelope.
use super::{CollectionDescription, TelemetryRecord};
use culprit_model::{Error, Result, error_detail::CollectionStop, locate_error};
use culprit_mssql_portable::reports::page_reads::PageServerReadStatistics;
use culprit_protocol::captured_snapshot::history::{HistoryScope, HistorySource, QueryHistoryFragment};

pub type CapturedQueryHistoryRead = culprit_protocol::captured_snapshot::history::CapturedQueryHistoryRead<
    CollectionDescription,
    PageServerReadStatistics,
>;
pub type RecordedQueryHistoryRead = culprit_protocol::capture_history::RecordedRead<CapturedQueryHistoryRead>;

impl HistorySource for CollectionDescription {
    fn history_scope(&self) -> Option<HistoryScope<'_>> {
        Some(HistoryScope { target: &self.target, partition: &self.partition, history: self.query_history()? })
    }
}

impl From<&super::RuntimeMeasurement> for TelemetryRecord {
    fn from(runtime: &super::RuntimeMeasurement) -> Self {
        Self::QueryRuntime(runtime.clone())
    }
}

impl TryFrom<TelemetryRecord> for QueryHistoryFragment<PageServerReadStatistics> {
    type Error = Error;

    fn try_from(record: TelemetryRecord) -> Result<Self> {
        match record {
            TelemetryRecord::QueryRuntime(row) => Ok(Self::Runtime(Box::new(row))),
            TelemetryRecord::QueryWaits(row) => Ok(Self::Waits(Box::new(row))),
            _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
}

impl From<&QueryHistoryFragment<PageServerReadStatistics>> for TelemetryRecord {
    fn from(fragment: &QueryHistoryFragment<PageServerReadStatistics>) -> Self {
        match fragment {
            QueryHistoryFragment::Runtime(row) => Self::QueryRuntime(row.as_ref().clone()),
            QueryHistoryFragment::Waits(row) => Self::QueryWaits(row.as_ref().clone()),
        }
    }
}
