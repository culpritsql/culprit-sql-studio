use super::*;
use crate::disclosure_probe::{SHOWN_CLIENT, stored_client};
use crate::reports::fixtures::ReportFixture;
use culprit_model::coverage::SourceState;
use culprit_model::i18n::ReportText;
use culprit_model::{
    ActivityKey, NativeActivityIdentity,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql_portable::reports::task_space::{TaskAllocationActivity, TaskSpaceReport};
use culprit_mssql_portable::reports::task_space::{TaskSpaceCurrentRequest, TaskSpaceExplanation, TaskSpaceIdentity};

fn current(statement: DefinitionPayload) -> TaskSpaceCurrentRequest {
    TaskSpaceCurrentRequest {
        request: ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "original-login".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "original-request".into() }),
            transaction: None,
        },
        observed_from: "2020-01-01T12:00:00.3Z".into(),
        observed_until: "2020-01-01T12:00:00.7Z".into(),
        statement,
        client: Some(ActivityClient { application: Some("reported-client".into()), user: None, host: None }),
    }
}
fn explanation(current_request: Option<TaskSpaceCurrentRequest>) -> TaskSpaceExplanation {
    TaskSpaceExplanation {
        observation_key: "original-task-reference".into(),
        task: TaskSpaceIdentity { session_id: "42".into(), request_id: "0".into(), execution_context_id: "1".into() },
        activity: TaskAllocationActivity::InternalObjects,
        current_request,
        title: ReportText::display_only("Native task"),
        explanation: ReportText::display_only("Allocation counters remain separate."),
        investigation: ReportText::display_only("Inspect original evidence."),
        verify: ReportText::display_only("Measure the tested change."),
    }
}

fn granted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    super::super::granted_policy_for(engine)
}

fn redacted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    SqlDisclosure::redacted(engine)
}

fn long_current_request() -> (TaskSpaceCurrentRequest, String) {
    let prefix = format!("SELECT {}col FROM", "[列], ".repeat(98));
    assert_eq!(prefix.chars().count(), 505);
    let raw = format!("{prefix} [orders_archive] WHERE note=N'current-mcp-secret-canary'");
    let payload = DefinitionPayload::sql_with_grammar(&raw, granted_policy().grammar());
    (current(payload), prefix)
}

#[test]
fn compact_current_request_keeps_its_interval_and_bounded_redacted_sql_without_private_payload_metadata() {
    let (context, prefix) = long_current_request();
    let value = entry(&explanation(Some(context.clone())), granted_policy());
    let current = &value["current_request"];
    assert_eq!(current["request"], json!(context.request));
    assert_eq!(current["request_check_bounds"], json!({"from":context.observed_from,"until":context.observed_until}));
    assert_eq!(current["client"], json!(context.client));
    assert_eq!(current["statement"]["preview"], format!("{prefix} [order"));
    assert_eq!(current["statement"]["preview"].as_str().unwrap().chars().count(), 512);
    assert_eq!(current["statement"]["preview_truncated"], true);
    assert_eq!(current["qualification"], culprit_model::t!("view.task_space.current_request.qualification"));
    for field in ["text", "sha256", "redaction_version"] {
        assert!(current["statement"].get(field).is_none());
    }
    for field in [
        "observed_at",
        "task_counter_time",
        "allocator",
        "cause",
        "module",
        "statement_identity",
        "plan_identity",
        "receipt",
    ] {
        assert!(current.get(field).is_none(), "{field}");
    }
    assert!(!value.to_string().contains("current-mcp-secret-canary"));
    assert!(entry(&explanation(None), granted_policy())["current_request"].is_null());
}

#[test]
fn shared_task_space_names_the_client_and_its_request_and_withholds_the_value() {
    let (context, prefix) = long_current_request();
    let value = entry(&explanation(Some(context.clone())), redacted_policy());
    let current = &value["current_request"];
    assert_eq!(current["client"], json!(context.client));
    assert_eq!(current["request_check_bounds"], json!({"from":context.observed_from,"until":context.observed_until}));
    assert_eq!(current["statement"]["preview"], prefix);
    assert_eq!(current["statement"]["preview_truncated"], true);
    let encoded = value.to_string();
    for name in ["original-login", "original-request"] {
        assert!(encoded.contains(name), "redacted task_space hides `{name}`");
    }
    assert!(!encoded.contains("current-mcp-secret-canary"), "{encoded}");
}

#[test]
fn compact_unavailable_current_sql_preserves_every_reason_without_an_alternate_body() {
    for reason in [
        PayloadUnavailable::Missing,
        PayloadUnavailable::Restricted,
        PayloadUnavailable::Encrypted,
        PayloadUnavailable::Oversized,
        PayloadUnavailable::RedactionFailed,
        PayloadUnavailable::NotCollected,
        PayloadUnavailable::SourceUnavailable,
    ] {
        let value = entry(&explanation(Some(current(DefinitionPayload::Unavailable { reason }))), granted_policy());
        assert_eq!(value["current_request"]["statement"], json!({"availability":"unavailable","reason":reason}));
    }
}

#[test]
fn regular_waits_uses_the_same_projection_and_its_existing_entry_limit() {
    let mut report: culprit_core::Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    report.put_native_fixture(culprit_core::NativeDetail::TaskSpace(Box::new(TaskSpaceReport {
        source_state: Some(SourceState::Partial),
        source_reason: None,
        title: culprit_model::message!("view.task_space.title").into(),
        summary: ReportText::display_only("Bounded observations"),
        limitations: vec![],
        entries: (0..super::super::PARTICIPANT_ENTRIES + 1)
            .map(|_| {
                explanation(Some(current(DefinitionPayload::sql_with_grammar(
                    "SELECT canonical_task_context WHERE id=9264",
                    culprit_portable_roster::builtin_roster()
                        .require(&culprit_portable_roster::engine_ids::MSSQL)
                        .unwrap()
                        .grammar(),
                ))))
            })
            .collect(),
    })));
    let value = crate::presentation::waits::wire::render_granted_fixture_report(&report).unwrap()["task_space"].clone();
    assert_eq!(value["entries_retained"], super::super::PARTICIPANT_ENTRIES + 1);
    assert_eq!(value["entries"].as_array().unwrap().len(), super::super::PARTICIPANT_ENTRIES);
    assert_eq!(value["entries"][0], entry(&report.sections.task_space().unwrap().entries[0], granted_policy()));
    assert!(!value.to_string().contains("9264"));
    let redacted =
        crate::presentation::waits::wire::render_redacted_fixture_report(&report).unwrap()["task_space"].clone();
    assert_eq!(redacted["entries"][0], entry(&report.sections.task_space().unwrap().entries[0], redacted_policy()));
    assert!(redacted.to_string().contains("reported-client"));
}

#[test]
fn nobody_sees_the_password_in_a_stored_clients_name() {
    let mut request = current(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    request.client.as_mut().unwrap().application = Some(stored_client());
    for policy in [granted_policy(), redacted_policy()] {
        let value = entry(&explanation(Some(request.clone())), policy);
        assert_eq!(value["current_request"]["client"]["application"], SHOWN_CLIENT);
    }
}
