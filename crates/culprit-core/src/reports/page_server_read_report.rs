//! Explanations retain the original runtime/plan identity. Remote read statistics establish no current owner.
#[cfg(test)]
export_bindings!(CollectedPageServerReadsAnalysis,);

use crate::collected_analysis::CollectedEvidenceContext;
use culprit_protocol::captured_snapshot::{CapturedReadRef, CapturedRecordReference};
use serde::Serialize;
use ts_rs::TS;

pub type PageServerReadEntryIdentity =
    culprit_mssql_portable::reports::page_reads::PageServerReadEntryIdentity<CapturedRecordReference>;
pub type PageServerReadEntry = culprit_mssql_portable::reports::page_reads::PageServerReadEntry<
    CapturedRecordReference,
    culprit_protocol::DiagnosticEvidenceRef,
>;
pub type PageServerReadReport = culprit_mssql::query_store::page_server_reads::report::PageServerReadReport<
    CapturedRecordReference,
    CapturedReadRef,
>;

#[derive(Serialize, TS, Clone, Debug)]
pub struct CollectedPageServerReadsAnalysis {
    pub context: CollectedEvidenceContext,
    /// Original definition source, complete native rows, receipts, gaps and archive acquisition bounds.
    pub definition_context: Option<Box<CollectedEvidenceContext>>,
    pub report: PageServerReadReport,
}
