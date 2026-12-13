//! A later lookup can explain retained evidence without rewriting its original native observation.
use super::{DiagnosticCheckpoint, Error};
use culprit_model::error_detail::CollectionStop;
mod lifecycle;
use lifecycle::focused_checkpoint;
mod analysis;
pub use analysis::{FocusedAnalysis, FocusedAnalysisInput, ReferencedObservation};
mod blocking;
mod current_request_work;
mod mssql;
pub use blocking::analyze_diagnostic_blocking;
pub use current_request_work::{DiagnosticCurrentRequestWorkRow, analyze_diagnostic_current_request_work};
pub(crate) use mssql::MssqlFocusFact;
pub use mssql::{
    DiagnosticCompilerRow, DiagnosticFocusRow, DiagnosticMemoryRow, DiagnosticPageTaskHolderRow,
    DiagnosticPageWriterRow, analyze_diagnostic_compilation_admission, analyze_diagnostic_memory,
    analyze_diagnostic_page_task_holders, analyze_diagnostic_page_wait, analyze_diagnostic_page_writers,
};

pub type DiagnosticFocusUpdate = culprit_protocol::diagnostic_revision::DiagnosticFocusUpdate<
    crate::telemetry::DiagnosticEpisode,
    crate::telemetry::DiagnosticInvestigationEvent,
>;

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
