//! Runtime measurements of a statement.

use super::Mssql;
use crate::engines::NativeQueryHistory;

impl NativeQueryHistory for Mssql {
    fn accepts_properties(&self, history: &culprit_protocol::QueryHistoryDescription) -> bool {
        culprit_mssql::query_store::page_server_reads::declared_availability(Some(history)).is_ok()
    }

    fn page_reads_match(
        &self,
        row: &crate::telemetry::RuntimeMeasurement,
        history: Option<&culprit_protocol::QueryHistoryDescription>,
    ) -> bool {
        culprit_mssql::query_store::page_server_reads::matches_declaration(row, history)
    }

    fn page_summarizer(&self) -> crate::NativePageSummarizer {
        culprit_mssql::query_store::page_server_reads::retained_summary
    }
}
