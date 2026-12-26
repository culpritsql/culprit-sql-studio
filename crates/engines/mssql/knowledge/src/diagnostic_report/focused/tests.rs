//! Why a question about memory or compiling has no report.
use super::*;
use crate::test_support::page_waits::writer;

/// Only a request that has gone on is a reason to ask again. What the server didn't show stays a gap.
#[test]
fn a_question_that_came_too_late_says_so_and_one_without_an_answer_does_not() {
    use DiagnosticAnalysisIssue::{EvidenceUnavailable, NativeContextGone, SourceChanged};
    use FocusSourceState::{Changed, Matched, Unverified};
    let (writers, context, _) = writer();
    let (latest, focus) = (writers.page, writers.waiter.participant);
    let snapshot = StateSnapshotDescription {
        dataset: (),
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        records: 0,
        sources: vec![],
    };
    for (source, seen, issue) in [
        (Matched, Some(false), NativeContextGone),
        (Matched, None, EvidenceUnavailable),
        (Unverified, Some(false), EvidenceUnavailable),
        (Changed, Some(false), SourceChanged),
    ] {
        let compiling = ActivityCompilationAdmissionFocusResult {
            focus: focus.clone(),
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            source,
            membership: match seen {
                Some(_) => CompilationAdmissionMembership::NotObserved,
                None => CompilationAdmissionMembership::Unverified,
            },
            gateways: vec![],
            waiters: None,
        };
        let memory = ActivityRequestMemoryFocusResult {
            focus: focus.clone(),
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            source,
            membership: match seen {
                Some(_) => RequestMemoryMembership::NotObserved,
                None => RequestMemoryMembership::Unverified,
            },
            subject: None,
            resource: None,
            peers: 0,
            others: None,
        };
        let expected = FocusResult::unresolved(None, issue);
        assert_eq!(compiling.gateway_analysis(&snapshot, None), expected, "{source:?}");
        assert_eq!(memory.grant_analysis(None, &latest).unwrap(), expected, "{source:?}");
    }
}
