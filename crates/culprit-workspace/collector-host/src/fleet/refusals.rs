//! A question that the server refused, and that somebody can still get answered.
use culprit_model::ErrorCode;
use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;

#[cfg(test)]
mod tests;

/// The server answered that it won't do this read. The same question can get its answer once someone has changed what
/// the refusal names, unlike one whose read failed or whose evidence is gone. A new reason has to be decided here.
pub fn may_ask_again(issue: &DiagnosticAnalysisIssue) -> bool {
    use DiagnosticAnalysisIssue as Issue;
    match issue {
        Issue::Refused { .. } => true,
        Issue::SourceUnavailable { code, .. } => {
            matches!(code, Some(ErrorCode::PermissionDenied | ErrorCode::Unsupported))
        }
        Issue::Queued
        | Issue::NoGapBetweenPolls
        | Issue::NotPlanned { .. }
        | Issue::CostUnqualified
        | Issue::PolicyChanged
        | Issue::MissingNativeIdentity { .. }
        | Issue::NativeContextGone
        | Issue::OnlyStatements
        | Issue::SourceChanged
        | Issue::BudgetExhausted
        | Issue::Unsupported
        | Issue::EvidenceUnavailable
        | Issue::Interrupted
        | Issue::Capacity => false,
    }
}
