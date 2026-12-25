//! What the reason tells why nobody asks a question, or why it has no answer.
use super::DiagnosticAnalysisIssue;
use culprit_model::ErrorCode;

#[cfg(test)]
mod tests;

impl DiagnosticAnalysisIssue {
    /// The server answered that it won't do this read. The same question can get its answer once someone has changed
    /// what the refusal names, unlike one whose read failed or whose evidence is gone. A new reason has to be decided
    /// here.
    pub fn may_be_asked_again(&self) -> bool {
        match self {
            Self::Refused { .. } => true,
            Self::SourceUnavailable { code, .. } => {
                matches!(code, Some(ErrorCode::PermissionDenied | ErrorCode::Unsupported))
            }
            Self::Queued
            | Self::NoGapBetweenPolls
            | Self::NotPlanned { .. }
            | Self::CostUnqualified
            | Self::PolicyChanged
            | Self::MissingNativeIdentity { .. }
            | Self::NativeContextGone
            | Self::SourceChanged
            | Self::BudgetExhausted
            | Self::Unsupported
            | Self::EvidenceUnavailable
            | Self::Interrupted
            | Self::Capacity => false,
        }
    }
}
