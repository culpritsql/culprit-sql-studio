//! A later lookup can explain retained evidence without rewriting its original native observation.
use super::{DiagnosticCheckpoint, Error};
use culprit_model::error_detail::CollectionStop;
mod lifecycle;
use lifecycle::focused_checkpoint;
mod analysis;
pub use analysis::ReferencedObservation;
pub(crate) use analysis::{FocusedAnalysis, FocusedAnalysisInput};
mod blocking;
mod current_request_work;
mod own_answer;
pub use blocking::analyze_diagnostic_blocking;
pub use current_request_work::analyze_diagnostic_current_request_work;
pub use own_answer::analyze_diagnostic_own_answer;

pub type DiagnosticFocusUpdate = culprit_protocol::diagnostic_revision::DiagnosticCommit<
    crate::telemetry::DiagnosticEpisode,
    crate::telemetry::DiagnosticInvestigationIntent,
>;

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
