use crate::{
    DiagnosticAnalysisStatus,
    collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity},
};
use culprit_model::{
    ErrorCode, LimitedResource, MeasurementScope,
    error::{PressureReading, SourceRefusal},
};

#[test]
fn only_a_question_that_was_refused_or_is_tried_again_may_be_asked_again() {
    use DiagnosticAnalysisIssue as Issue;
    let failed = |code| Issue::SourceUnavailable { code, stopped: None };
    for refused in [
        failed(Some(ErrorCode::PermissionDenied)),
        failed(Some(ErrorCode::Unsupported)),
        Issue::Refused { refusal: SourceRefusal::NOT_OFFERED },
    ] {
        assert_eq!(
            (refused.may_be_asked_again(), refused.is_tried_again(), refused.outlives_its_incident()),
            (true, false, false),
            "{refused:?}"
        );
    }
    // Only the tries of the first one are counted, so only they end by themselves.
    for (again, outlives) in [(Issue::NotPlanned { rule: Some("fixture".into()) }, true), (put_off(Some(92.0)), false)]
    {
        let said = (again.may_be_asked_again(), again.is_tried_again(), again.outlives_its_incident());
        assert_eq!(said, (true, true, outlives), "{again:?}");
    }
    for ended in [
        failed(None),
        failed(Some(ErrorCode::Timeout)),
        failed(Some(ErrorCode::AuthFailed)),
        Issue::Unsupported,
        Issue::EvidenceUnavailable,
        Issue::SourceChanged,
        Issue::Interrupted,
        Issue::GivenUp { rule: "fixture".into(), tries: 6 },
    ] {
        assert_eq!(
            (ended.may_be_asked_again(), ended.is_tried_again(), ended.outlives_its_incident()),
            (false, false, false),
            "{ended:?}"
        );
    }
}

/// The load of the whole server was `value` with a limit of 80, or nobody knows it.
fn put_off(value: Option<f64>) -> DiagnosticAnalysisIssue {
    let unknown = PressureReading::without_sample(MeasurementScope::Server, None);
    let load = match value {
        Some(value) => PressureReading {
            resource: Some(LimitedResource::Cpu),
            metric: Some("avg_instance_cpu_percent".into()),
            value: Some(value),
            limit: Some(80.0),
            sample_age_seconds: Some(12),
            ..unknown
        },
        None => unknown,
    };
    DiagnosticAnalysisIssue::PutOff { load }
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
            Issue::SourceUnavailable { code: Some(_), .. } => Issue::Refused { refusal: SourceRefusal::NOT_OFFERED },
            Issue::Refused { .. } => put_off(None),
            Issue::PutOff { .. } => Issue::BudgetExhausted,
            Issue::BudgetExhausted => Issue::Unsupported,
            Issue::Unsupported => Issue::EvidenceUnavailable,
            Issue::EvidenceUnavailable => Issue::ConnectionUnproven,
            Issue::ConnectionUnproven => Issue::NoRoute,
            Issue::NoRoute => Issue::AskedByAnother,
            Issue::AskedByAnother => Issue::Interrupted,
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

/// Two reasons that say the same do so in both directions, and through a third one. Without that, a reader would miss a
/// change that comes in small steps.
#[test]
fn a_new_measurement_of_the_same_load_repeats_the_reason_and_nothing_else_does() {
    let mut reasons = all();
    reasons.extend([put_off(Some(92.0)), put_off(Some(92.1)), put_off(Some(140.0))]);
    let same = |one: &DiagnosticAnalysisIssue, other: &DiagnosticAnalysisIssue| {
        let known = |issue: &DiagnosticAnalysisIssue| match issue {
            DiagnosticAnalysisIssue::PutOff { load } => Some(load.is_known()),
            _ => None,
        };
        one == other || known(one).is_some() && known(one) == known(other)
    };
    for one in &reasons {
        for other in &reasons {
            assert_eq!(one.repeats(other), same(one, other), "{one:?} {other:?}");
        }
    }
}

/// While a question is asked again, its incident says why the last try had no answer. It never goes on saying that nobody
/// asks.
#[test]
fn only_the_reason_of_a_try_stays_while_the_question_is_asked_again() {
    use DiagnosticAnalysisIssue as Issue;
    assert_eq!(Issue::while_asked(None), None);
    let stay = all().into_iter().filter(|issue| Issue::while_asked(Some(issue)).is_some());
    let names = stay.map(|issue| serde_json::to_value(issue).unwrap()["kind"].as_str().unwrap().to_owned());
    let mut names = names.collect::<Vec<_>>();
    names.dedup();
    let expected = ["not-planned", "source-unavailable", "refused", "put-off", "budget-exhausted", "interrupted"];
    assert_eq!(names, expected);
}

#[test]
fn a_poll_keeps_the_load_that_put_a_question_off_unless_it_finds_why_nobody_asks() {
    use DiagnosticAnalysisIssue as Issue;
    let known = put_off(Some(92.0));
    for found in all() {
        let stays = matches!(found, Issue::Queued | Issue::NoGapBetweenPolls);
        let expected = if stays { known.clone() } else { found.clone() };
        assert_eq!(Issue::after_poll(Some(&known), found), expected);
    }
}
