use super::super::tests::{granted_policy, redacted_policy};
use super::*;
use culprit_model::{ActivityKey, NativeActivityIdentity, NativeIdentity, SourceState, i18n::ReportText};
use culprit_mssql_portable::reports::admission::{CompilerGatewayExplanation, CompilerWaiterExplanation};

/// More requests and gateways than an answer names, and what only the original may say of them.
fn report() -> CompilerAdmissionReport {
    let session = NativeActivityIdentity { id: "42".into(), generation: "generation-of-the-session".into() };
    let waiter = |index| CompilerWaiterExplanation {
        observation_key: format!("waiter-{index}"),
        activity: ActivityKey { session: session.clone(), request: None, transaction: None },
        title: t!("view.compiler_admission.waiter.title", request = "0"),
        explanation: message!("view.compiler_admission.waiter.explanation").into(),
        investigation: message!("view.compiler_admission.waiter.investigate").into(),
        verify: message!("view.compiler_admission.waiter.verify").into(),
    };
    let gateway = |index| CompilerGatewayExplanation {
        observation_key: format!("gateway-{index}"),
        identity: NativeIdentity::new("the name that the server gave").qualified("owner", "private-host.invalid"),
        title: t!("view.compiler_admission.gateway.title", gate = "Big Gateway", pool = "2"),
        explanation: "Active: 1; configured limit: 4; waiting: 9007199254740993.".into(),
    };
    CompilerAdmissionReport {
        source_state: Some(SourceState::Partial),
        source_reason: Some(ReportText::display_only("the words of the server")),
        title: message!("view.compiler_admission.title").into(),
        summary: t!("view.compiler_admission.summary.waiter"),
        limitations: vec![message!("view.compiler_admission.limit.ownership").into()],
        waiters: (0..ENTRIES + 3).map(waiter).collect(),
        gateways: (0..ENTRIES + 2).map(gateway).collect(),
    }
}

#[test]
fn an_answer_names_a_few_requests_and_gateways_and_how_many_there_are() {
    let value = shown(&report(), redacted_policy());
    for (lane, all) in [("waiters", ENTRIES + 3), ("gateways", ENTRIES + 2)] {
        assert_eq!(value[lane].as_array().unwrap().len(), ENTRIES, "{lane}");
        assert_eq!(value[format!("{lane}_retained")], all, "{lane}");
    }
    let words = value.to_string();
    assert!(words.contains("9007199254740993"));
    for private in ["private-host.invalid", "generation-of-the-session", "the name that the server gave"] {
        assert!(!words.contains(private), "{private}");
    }
}

#[test]
fn only_a_reader_with_the_original_sees_why_the_server_refused() {
    assert_eq!(shown(&report(), granted_policy())["source_reason"], "the words of the server");
    assert!(shown(&report(), redacted_policy())["source_reason"].is_null());
}

#[test]
fn a_read_that_brought_nothing_still_says_how_it_ended() {
    for state in [SourceState::Empty, SourceState::Partial, SourceState::Unavailable] {
        let nothing =
            CompilerAdmissionReport { source_state: Some(state), waiters: vec![], gateways: vec![], ..report() };
        let value = shown(&nothing, granted_policy());
        assert_eq!(value["source_state"], json!(state));
        assert_eq!((&value["waiters_retained"], &value["gateways_retained"]), (&json!(0), &json!(0)));
        assert!(!value["limitations"].as_array().unwrap().is_empty());
    }
}

#[test]
fn the_text_names_the_requests_before_the_gateways() {
    let first = |waiters| {
        let mut report = report();
        report.waiters.truncate(waiters);
        let text = text(&report);
        let names = |title: &str| text.matches(title).count();
        (names(&report.gateways[0].title), names(&t!("view.compiler_admission.waiter.title", request = "0")))
    };
    assert_eq!(first(1), (BRIEF_FINDING_LIMIT - 1, 1));
    assert_eq!(first(ENTRIES), (0, BRIEF_FINDING_LIMIT));
}

#[test]
fn the_text_says_how_many_requests_and_gateways_it_leaves_out() {
    let mut report = report();
    let all = (report.waiters.len() + report.gateways.len()).to_string();
    assert!(text(&report).contains(&t!("evidence.cli.entries_shown", shown = "3", available = &all)));
    report.waiters.clear();
    report.gateways.truncate(BRIEF_FINDING_LIMIT);
    let around = ["the title", "the summary", "that the source is partial", "why", "one limit"];
    assert_eq!(text(&report).lines().count(), around.len() + BRIEF_FINDING_LIMIT, "{around:?}, and no line about more");
}
