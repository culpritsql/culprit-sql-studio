//! SQL Server's sharing rules for native evidence embedded in a snapshot.

use super::Mssql;
use crate::engines::{NativeSnapshotRedaction, SharingGap};
use culprit_model::native_counters::NativeCounterSet;
use culprit_mssql::redact;
use culprit_mssql_portable::reports::page_reads::PageServerReadSummary;

impl NativeSnapshotRedaction for Mssql {
    fn page_server_reads(&self, summary: &mut PageServerReadSummary) -> culprit_model::Result<()> {
        redact::redact_page_server_read_summary(summary)
    }

    fn resource_counters(
        &self,
        counters: Vec<NativeCounterSet>,
        known: Option<fn(&str) -> bool>,
    ) -> Result<Vec<NativeCounterSet>, Vec<SharingGap>> {
        redact::share_resource_counters(counters, known)
    }
}
