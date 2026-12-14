//! Thin re-exports of SQL Server page-server-read report DTOs from `culprit-mssql`.
#[cfg(test)]
export_bindings!(CollectedPageServerReadsAnalysis,);

use crate::collected_analysis::CollectedEvidenceContext;

pub use culprit_mssql::query_store::page_server_reads::report::{
    CapturedPageServerReadEntry as PageServerReadEntry,
    CapturedPageServerReadEntryIdentity as PageServerReadEntryIdentity,
    CapturedPageServerReadReport as PageServerReadReport,
};
pub type CollectedPageServerReadsAnalysis =
    culprit_mssql::query_store::page_server_reads::report::CollectedPageServerReadsAnalysis<CollectedEvidenceContext>;
