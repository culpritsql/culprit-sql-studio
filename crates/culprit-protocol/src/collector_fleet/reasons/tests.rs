use crate::{
    DiagnosticAnalysisStatus,
    collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity},
};
use culprit_model::{
    ErrorCode, MeasurementScope,
    error::{PressureReading, SourceRefusal},
};

#[test]
fn only_a_question_that_was_refused_or_is_tried_again_may_be_asked_again() {
    use DiagnosticAnalysisIssue as Issue;
    let failed = |code| Issue::SourceUnavailable { code, stopped: None };
    for refused in [
        failed(Some(ErrorCode::PermissionDenied)),
        failed(Some(ErrorCode::Unsupported)),
        Issue::Refused { refusal: SourceRefusal::ReadOnly },
    ] {
        assert_eq!((refused.may_be_asked_again(), refused.is_tried_again()), (true, false), "{refused:?}");
    }
    let broken = Issue::NotPlanned { rule: Some("fixture".into()) };
    assert_eq!((broken.may_be_asked_again(), broken.is_tried_again()), (true, true));
    for ended in [
        failed(None),
        failed(Some(ErrorCode::Timeout)),
        failed(Some(ErrorCode::AuthFailed)),
        Issue::Unsupported,
        Issue::EvidenceUnavailable,
        Issue::SourceChanged,
        Issue::Interrupted,
        Issue::PutOff { load: PressureReading::without_sample(MeasurementScope::Server, None) },
        Issue::GivenUp { rule: "fixture".into(), tries: 6 },
    ] {
        assert_eq!((ended.may_be_asked_again(), ended.is_tried_again()), (false, false), "{ended:?}");
    }
}

/// Every reason, and both kinds of those that depend on what the server said. A new one doesn't compile until it is in
/// this chain.
fn all() -> Vec<DiagnosticAnalysisIssue> {
    use DiagnosticAnalysisIssue as Issue;
    let next = |issue: &Issue| {
        Some(match issue {
            Issue::Queued => Issue::NoGapBetweenPolls,
            Issue::NoGapBetweenPolls => {
                let databases = ["orders", "billing"].map(str::to_owned);
                Issue::PoolRests { since: "2026-01-05T10:00:00Z".into(), databases }
            }
            Issue::PoolRests { .. } => Issue::NotPlanned { rule: None },
            Issue::NotPlanned { .. } => Issue::CostUnqualified,
            Issue::CostUnqualified => Issue::PolicyChanged,
            Issue::PolicyChanged => Issue::MissingNativeIdentity { part: MissingIdentity::Epoch },
            Issue::MissingNativeIdentity { .. } => Issue::NativeContextGone,
            Issue::NativeContextGone => Issue::OnlyStatements,
            Issue::OnlyStatements => Issue::SourceChanged,
            Issue::SourceChanged => Issue::SourceUnavailable { code: None, stopped: None },
            Issue::SourceUnavailable { code: None, .. } => {
                Issue::SourceUnavailable { code: Some(ErrorCode::PermissionDenied), stopped: None }
            }
            Issue::SourceUnavailable { code: Some(_), .. } => Issue::Refused { refusal: SourceRefusal::ReadOnly },
            Issue::Refused { .. } => {
                Issue::PutOff { load: PressureReading::without_sample(MeasurementScope::Server, None) }
            }
            Issue::PutOff { .. } => Issue::BudgetExhausted,
            Issue::BudgetExhausted => Issue::Unsupported,
            Issue::Unsupported => Issue::EvidenceUnavailable,
            Issue::EvidenceUnavailable => Issue::ConnectionUnproven,
            Issue::ConnectionUnproven => Issue::NoRoute,
            Issue::NoRoute => Issue::Interrupted,
            Issue::Interrupted => Issue::Capacity,
            Issue::Capacity => Issue::GivenUp { rule: "fixture".into(), tries: 6 },
            Issue::GivenUp { .. } => return None,
        })
    };
    std::iter::successors(Some(Issue::Queued), next).collect()
}

/// Every poll writes one revision anyway. What the search for questions finds between two polls may add one, but not one
/// for each poll.
#[test]
fn two_reasons_never_take_turns() {
    use DiagnosticAnalysisIssue as Issue;
    for poll in all() {
        for search in all() {
            let (mut says, mut added) = (None, 0);
            for _ in 0..50 {
                says = Some(Issue::after_poll(says.as_ref(), poll.clone()));
                // A question that is in the queue isn't searched for again.
                let searched = search != Issue::Queued || added == 0;
                if searched && search.is_news(says.as_ref()) {
                    says = Some(search.clone());
                    added += 1;
                }
            }
            let (says, pair) = (says.unwrap(), format!("{poll:?} and {search:?}"));
            assert!(added <= 1, "{pair}: {added}");
            if search != Issue::Queued {
                assert_eq!(says.outlasts_polls(), poll.outlasts_polls() || search.outlasts_polls(), "{pair}: {says:?}");
            }
        }
    }
}

/// Nobody asks the same question again after its answer, so a poll that says "queued" would promise what never comes.
#[test]
fn an_answer_that_lacks_something_keeps_its_reason_whatever_a_poll_finds() {
    use DiagnosticAnalysisStatus as Status;
    let open = [Status::Pending, Status::Deferred, Status::Collecting];
    for known in all() {
        for found in all() {
            assert_eq!(Status::Partial.reason_after_poll(Some(&known), found.clone()), None, "{known:?} {found:?}");
            let after_poll = Some(DiagnosticAnalysisIssue::after_poll(Some(&known), found.clone()));
            for status in open {
                assert_eq!(status.reason_after_poll(Some(&known), found.clone()), after_poll, "{status:?}");
            }
        }
    }
}

#[test]
fn a_question_in_the_queue_ends_only_a_reason_that_lasts() {
    use DiagnosticAnalysisIssue as Issue;
    for known in all() {
        assert_eq!(Issue::Queued.is_news(Some(&known)), known.outlasts_polls(), "{known:?}");
    }
    assert!(!Issue::Queued.is_news(None));
}
