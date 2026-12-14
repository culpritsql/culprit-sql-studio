use super::{DiagnosticEvidenceRef, Serialize, SourceReadQuestion, SourceReadStage, SourceReadStages};
use crate::telemetry::DiagnosticEpisode;

impl DiagnosticEpisode {
    /// Prefer transient current evidence when its actual selected route passes the existing admission owner.
    /// Unsupported/unqualified routes still fall through; this ordering grants no native work or new budget.
    pub fn source_read_admission_order(&self) -> Vec<&SourceReadStage> {
        SourceReadStages::admission_order(self)
    }
}

/// The answered question and original row that supply an independently verified reusable context.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct SourceReadContextReuse<'a> {
    pub question: SourceReadQuestion,
    pub reference: &'a DiagnosticEvidenceRef,
}
