use super::*;
use culprit_model::{error::SourceRefusal, error_detail::CollectionStop};

const SECOND: Duration = Duration::from_secs(1);
const LACKS_PERMISSION: DiagnosticAnalysisIssue = DiagnosticAnalysisIssue::SourceUnavailable {
    code: Some(ErrorCode::PermissionDenied),
    stopped: Some(CollectionStop::SourceUnavailable),
};

fn server(started: &str, writable: bool) -> ServerRun {
    ServerRun(Some(started.into()), Some(writable))
}

fn unsupported() -> DiagnosticAnalysisIssue {
    DiagnosticAnalysisIssue::Refused { refusal: SourceRefusal::switched_off("performance_schema") }
}

#[test]
fn a_missing_right_rests_for_a_day_on_one_saved_connection() {
    let mut refusals = Refusals::default();
    refusals.remember("workers", "first login", server("monday", true), LACKS_PERMISSION, SECOND);
    let answer = |refusals: &Refusals, family: &str, login: &str| {
        refusals.answer(family, login, &server("tuesday", false)).cloned()
    };
    assert_eq!(answer(&refusals, "workers", "first login"), Some(LACKS_PERMISSION), "a restart grants nothing");
    for (family, login) in [("workers", "second login"), ("blocking", "first login")] {
        assert_eq!(answer(&refusals, family, login), None);
    }
    refusals.forget_old(REST);
    assert!(answer(&refusals, "workers", "first login").is_some());
    refusals.forget_old(REST + SECOND);
    assert_eq!(answer(&refusals, "workers", "first login"), None);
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
    refusals.forget_old(REST + SECOND);
    assert_eq!(refusals.answer("locks", "login", &server("monday", true)), None);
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
