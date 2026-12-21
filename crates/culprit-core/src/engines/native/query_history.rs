//! Validate and interpret the native measurements and intervals of retained query history.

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

    /// Summarize retained page-server read statistics across runtime rows if owned by this engine.
    fn retained_page_summary(
        &self,
        _rows: &[culprit_evidence::original_projection::window::history::RuntimeRow<
            '_,
            crate::telemetry::TelemetryRecord,
            culprit_mssql_portable::reports::page_reads::PageServerReadStatistics,
        >],
        _limitations: &mut Vec<culprit_model::derived_diagnosis::CollectedAnalysisLimitation>,
    ) -> Option<Box<culprit_mssql_portable::reports::page_reads::PageServerReadSummary>> {
        None
    }

    /// Extract a native query-history interval for an original-observation diagnostic episode, if owned by this engine.
    fn episode_interval(
        &self,
        _episode: &crate::telemetry::DiagnosticEpisode,
        _out: &mut Option<culprit_model::time::TelemetryInterval>,
    ) {
    }
}

impl NativeQueryHistory for super::Portable {}

impl dyn NativeQueryHistory {
    pub(crate) fn retained_page_summary_for_rows(
        rows: &[culprit_evidence::original_projection::window::history::RuntimeRow<
            '_,
            crate::telemetry::TelemetryRecord,
            culprit_mssql_portable::reports::page_reads::PageServerReadStatistics,
        >],
        limitations: &mut Vec<culprit_model::derived_diagnosis::CollectedAnalysisLimitation>,
    ) -> Option<Box<culprit_mssql_portable::reports::page_reads::PageServerReadSummary>> {
        super::registry::builtin()
            .entries()
            .find_map(|owner| owner.spec.query_history().retained_page_summary(rows, limitations))
    }
}
