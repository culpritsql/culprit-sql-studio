//! Validate and interpret the native measurements and intervals of retained query history.

pub type NativePageSummarizer = culprit_evidence::original_projection::window::history::PageSummarizer<
    crate::telemetry::TelemetryRecord,
    culprit_mssql_portable::reports::page_reads::PageServerReadStatistics,
    culprit_mssql_portable::reports::page_reads::PageServerReadSummary,
>;

pub trait NativeQueryHistory: Send + Sync {
    fn accepts_properties(&self, history: &culprit_protocol::QueryHistoryDescription) -> bool {
        !history.native_properties.contains_key("page_server_reads")
    }

    fn page_reads_match(
        &self,
        row: &crate::telemetry::RuntimeMeasurement,
        history: Option<&culprit_protocol::QueryHistoryDescription>,
    ) -> bool {
        row.page_server_reads.is_none() && history.is_none_or(|history| self.accepts_properties(history))
    }

    /// The default owner makes no claim to a page measurement from another engine.
    fn page_summarizer(&self) -> NativePageSummarizer {
        |_, _| None
    }

    /// Extract a native query-history interval for an original-observation diagnostic episode, if owned by this engine.
    fn episode_interval(
        &self,
        _episode: &crate::telemetry::DiagnosticEpisode,
    ) -> Option<culprit_model::time::TelemetryInterval> {
        None
    }
}

impl NativeQueryHistory for super::Portable {}
