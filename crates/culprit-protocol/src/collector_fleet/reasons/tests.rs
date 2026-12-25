use crate::collector_fleet::DiagnosticAnalysisIssue;
use culprit_model::{ErrorCode, error::SourceRefusal};

#[test]
fn only_a_question_that_the_server_refused_may_be_asked_again() {
    use DiagnosticAnalysisIssue as Issue;
    let failed = |code| Issue::SourceUnavailable { code, stopped: None };
    for refused in [
        failed(Some(ErrorCode::PermissionDenied)),
        failed(Some(ErrorCode::Unsupported)),
        Issue::Refused { refusal: SourceRefusal::ReadOnly },
    ] {
        assert!(refused.may_be_asked_again(), "{refused:?}");
    }
    for ended in [
        failed(None),
        failed(Some(ErrorCode::Timeout)),
        failed(Some(ErrorCode::AuthFailed)),
        Issue::Unsupported,
        Issue::EvidenceUnavailable,
        Issue::SourceChanged,
        Issue::Interrupted,
    ] {
        assert!(!ended.may_be_asked_again(), "{ended:?}");
    }
}
