//! A report that only one engine has goes through the whole answer in its engine's words, and in no others.
use super::*;
use crate::presentation::native;
use crate::reports::fixtures::ReportFixture;
use culprit_model::{
    ActivityKey, NativeActivityIdentity,
    coverage::SourceState,
    i18n::ReportText,
    plan::{ActivityClient, DefinitionPayload},
};
use culprit_mssql::own_reports::MssqlReport;
use culprit_mssql_portable::reports::task_space::{
    TaskAllocationActivity, TaskSpaceCurrentRequest, TaskSpaceExplanation, TaskSpaceIdentity, TaskSpaceReport,
};

fn mssql() -> culprit_model::Engine {
    culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap()
}

fn explanation() -> TaskSpaceExplanation {
    let current = TaskSpaceCurrentRequest {
        request: ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "original-login".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "original-request".into() }),
            transaction: None,
        },
        observed_from: "2020-01-01T12:00:00.3Z".into(),
        observed_until: "2020-01-01T12:00:00.7Z".into(),
        statement: DefinitionPayload::sql_with_grammar(
            "SELECT canonical_task_context WHERE id=9264",
            mssql().grammar(),
        ),
        client: Some(ActivityClient { application: Some("reported-client".into()), user: None, host: None }),
    };
    TaskSpaceExplanation {
        observation_key: "original-task-reference".into(),
        task: TaskSpaceIdentity { session_id: "42".into(), request_id: "0".into(), execution_context_id: "1".into() },
        activity: TaskAllocationActivity::InternalObjects,
        current_request: Some(current),
        title: ReportText::display_only("Native task"),
        explanation: ReportText::display_only("Allocation counters remain separate."),
        investigation: ReportText::display_only("Inspect original evidence."),
        verify: ReportText::display_only("Measure the tested change."),
    }
}

#[test]
fn regular_waits_uses_the_same_projection_and_its_existing_entry_limit() {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let own = MssqlReport::TaskSpace(Box::new(TaskSpaceReport {
        source_state: Some(SourceState::Partial),
        source_reason: None,
        title: culprit_model::message!("view.task_space.title").into(),
        summary: ReportText::display_only("Bounded observations"),
        limitations: vec![],
        entries: (0..PARTICIPANT_ENTRIES + 1).map(|_| explanation()).collect(),
    }));
    report.put_engine_fixture(own.clone());
    let value = render_granted_fixture_report(&report).unwrap()["task_space"].clone();
    assert_eq!(value["entries_retained"], PARTICIPANT_ENTRIES + 1);
    assert_eq!(value["entries"].as_array().unwrap().len(), PARTICIPANT_ENTRIES);
    assert_eq!(value, own.shown(granted_policy_for(mssql())).only().unwrap());
    assert!(!value.to_string().contains("9264"));
    let redacted = redacted_sections(&report)["task_space"].clone();
    assert_eq!(redacted, own.shown(SqlDisclosure::redacted(mssql())).only().unwrap());
    assert!(redacted.to_string().contains("reported-client"));
}

#[test]
fn each_history_of_changes_stands_under_its_own_name_in_the_whole_answer() {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let reason = culprit_model::message!("view.change_capture.history.invalid");
    let own = MssqlReport::ChangeFeed(vec![culprit_mssql::operations::change_feed::unavailable(&reason)]);
    report.put_engine_fixture(own.clone());
    let answer = render_granted_fixture_report(&report).unwrap();
    assert_eq!(answer["change_feed"], json!([own.shown(granted_policy_for(mssql())).only().unwrap()]));
    assert!(answer.get("cdc").is_none(), "nobody asked for it");
}

#[test]
fn a_printed_scan_has_every_report_that_only_its_engine_makes() {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let own = MssqlReport::TaskSpace(Box::new(TaskSpaceReport {
        source_state: Some(SourceState::Collected),
        source_reason: None,
        title: culprit_model::message!("view.task_space.title").into(),
        summary: ReportText::display_only("Bounded observations"),
        limitations: vec![],
        entries: vec![explanation()],
    }));
    let words = own.text().only().unwrap();
    report.put_engine_fixture(own);
    assert_eq!(native::scan_text(&report.sections, false).iter().filter(|text| **text == words).count(), 1);
    assert!(native::scan_markdown(&report.sections).contains(&words));
}
