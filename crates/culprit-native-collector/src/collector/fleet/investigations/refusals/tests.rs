use super::*;
use culprit_model::error::DeclaredRight;
use culprit_model::error_detail::CollectionStop;

const SECOND: Duration = Duration::from_secs(1);
const LACKS_PERMISSION: DiagnosticAnalysisIssue = DiagnosticAnalysisIssue::SourceUnavailable {
    code: Some(ErrorCode::PermissionDenied),
    stopped: Some(CollectionStop::SourceUnavailable),
};

fn server(started: &str, writable: bool) -> ServerRun {
    ServerRun(Some(started.into()), Some(writable))
}

fn refused(refusal: SourceRefusal) -> DiagnosticAnalysisIssue {
    DiagnosticAnalysisIssue::Refused { refusal }
}

fn unsupported() -> DiagnosticAnalysisIssue {
    refused(SourceRefusal::unapproved_release("MySQL 8.0", &["MySQL 8.4"]))
}

#[test]
fn a_missing_right_rests_on_one_saved_connection_also_after_a_restart_of_the_server() {
    let mut refusals = Refusals::default();
    refusals.remember("workers", "first login", server("monday", true), LACKS_PERMISSION, SECOND);
    let answer = |family: &str, login: &str| refusals.answer(family, login, &server("tuesday", false)).cloned();
    assert_eq!(answer("workers", "first login"), Some(LACKS_PERMISSION), "a restart grants nothing");
    for (family, login) in [("workers", "second login"), ("blocking", "first login")] {
        assert_eq!(answer(family, login), None);
    }
}

#[test]
fn what_an_operator_can_change_rests_for_an_hour_and_everything_else_for_a_day() {
    for (issue, hours) in [
        (LACKS_PERMISSION, 1),
        (refused(SourceRefusal::missing_right(&[DeclaredRight::everywhere("PROCESS")])), 1),
        (refused(SourceRefusal::switched_off("performance_schema")), 1),
        (unsupported(), 24),
        (refused(SourceRefusal::NOT_OFFERED), 24),
        (DiagnosticAnalysisIssue::SourceUnavailable { code: Some(ErrorCode::Unsupported), stopped: None }, 24),
    ] {
        let mut refusals = Refusals::default();
        refusals.remember("locks", "login", server("monday", true), issue.clone(), SECOND);
        for (now, rests) in [(ASKED_AGAIN_AFTER * hours, true), (ASKED_AGAIN_AFTER * hours + SECOND, false)] {
            refusals.end_rests(now);
            assert_eq!(refusals.answer("locks", "login", &server("monday", true)).is_some(), rests, "{issue:?}");
            assert!(refusals.has("locks", "login"), "{issue:?}");
        }
    }
}

#[test]
fn what_a_server_does_not_support_is_asked_again_after_its_restart_or_in_another_role() {
    let mut refusals = Refusals::default();
    refusals.remember("locks", "login", server("monday", true), unsupported(), SECOND);
    assert_eq!(refusals.answer("locks", "login", &server("monday", true)), Some(&unsupported()));
    for (login, server) in
        [("login", server("tuesday", true)), ("login", server("monday", false)), ("other", server("monday", true))]
    {
        assert_eq!(refusals.answer("locks", login, &server), None);
    }
}

#[test]
fn the_same_refusal_is_new_again_only_after_an_answer_another_reason_or_another_connection() {
    let mut refusals = Refusals::default();
    let mut ask = |login: &str, issue: DiagnosticAnalysisIssue, answered: bool| {
        if answered {
            refusals.forget("workers");
        }
        refusals.end_rests(ASKED_AGAIN_AFTER * 100);
        refusals.remember("workers", login, server("monday", true), issue, SECOND)
    };
    let news = [
        ask("login", LACKS_PERMISSION, false),
        ask("login", LACKS_PERMISSION, false),
        ask("login", LACKS_PERMISSION, false),
        ask("login", unsupported(), false),
        ask("login", unsupported(), false),
        ask("other", unsupported(), false),
        ask("other", unsupported(), true),
    ];
    assert_eq!(news, [true, false, false, true, false, true, true]);
}

#[test]
fn a_full_memory_forgets_its_oldest_refusal() {
    let mut refusals = Refusals::default();
    for number in 0..=MAX_FOCUSED_FAMILIES {
        let at = SECOND * number as u32;
        refusals.remember(&number.to_string(), "login", server("monday", true), LACKS_PERMISSION, at);
    }
    assert_eq!(refusals.0.len(), MAX_FOCUSED_FAMILIES);
    let kept = |family: &str| refusals.answer(family, "login", &server("monday", true)).is_some();
    assert_eq!(["0", "1", &MAX_FOCUSED_FAMILIES.to_string()].map(kept), [false, true, true]);
}
