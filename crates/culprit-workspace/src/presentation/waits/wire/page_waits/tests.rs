use crate::disclosure_probe::{SHOWN_CLIENT, stored_client};
use crate::reports::fixtures::ReportFixture;
use culprit_core::Report;
use culprit_model::coverage::SourceState;
use culprit_model::i18n::ReportText;
use culprit_model::{
    ActivityKey, CaptureIdentity, NativeActivityIdentity,
    identity::NativeIdentity,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable, digest},
    request_code::{CodeContent, CodeIdentity, CodePhase, RequestCode},
};
use culprit_mssql::presentation::{
    PageWaitExplanation, PageWaitRecordedIncident, PageWaitRecordedRequest, PageWaitReport,
};
use culprit_mssql_portable::reports::page_waits::PageWaitTaskReference;
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream};
use serde_json::{Value, json};

fn incident(sql: DefinitionPayload) -> PageWaitRecordedIncident {
    let request = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "original-login-generation".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "original-request-generation".into() }),
        transaction: None,
    };
    PageWaitRecordedIncident {
        original: DiagnosticEvidenceRef {
            origin: Default::default(),
            capture: CaptureIdentity { observation_id: "private-original-capture-canary".into(), revision: None },
            manifest_sha256: digest(b"private manifest").into(),
            source_scope_id: digest(b"private scope"),
            stream: TelemetryStream::ActivityObservations,
            native_key: NativeRecordIdentity::Activity(request.clone()),
            batch_id: digest(b"private batch"),
            record_id: digest(b"private semantic record").into(),
            payload_sha256: digest(b"private original payload").into(),
            representation_version: REPRESENTATION_VERSION,
            row_ordinal: 17,
        },
        observed_at: "2026-11-13T10:00:00.025Z".into(),
        request,
        resource: culprit_model::wait_resources::ObservedWaitResource {
            kind: culprit_model::wait_resources::WaitResourceKind::MemoryPage,
            native: NativeIdentity::new("5:1:42"),
        },
        sql,
        code: None,
        client: Some(ActivityClient {
            application: Some("observed-app".into()),
            user: Some("observed-user".into()),
            host: Some("observed-host".into()),
        }),
    }
}

fn report(incident: Option<PageWaitRecordedIncident>) -> Report {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    report.put_engine_fixture(culprit_mssql::own_reports::MssqlReport::PageWaits(Box::new(PageWaitReport {
        source_state: Some(SourceState::Partial),
        source_reason: Some(culprit_model::i18n::ReportText::display_only("Current page visibility is partial.")),
        title: culprit_model::message!("view.page_waits.title").into(),
        summary: culprit_model::t!("view.page_waits.summary.empty"),
        recorded_incident: incident,
        limitations: vec![culprit_model::message!("view.page_waits.limit.ownership").into()],
        entries: vec![],
    })));
    report
}

fn compact(report: &Report) -> Value {
    crate::presentation::waits::wire::render_granted_fixture_report(report).unwrap()["page_waits"].clone()
}

fn compact_redacted(report: &Report) -> Value {
    crate::presentation::waits::wire::redacted_sections(report)["page_waits"].clone()
}

fn task_report(sql: DefinitionPayload) -> Report {
    let original = incident(sql);
    let mut report = report(None);
    report.edit_fixture(
        |s| match s {
            culprit_core::ReportSection::Engine {
                detail: culprit_core::EngineReport::Mssql(culprit_mssql::own_reports::MssqlReport::PageWaits(value)),
                ..
            } => Some(value),
            _ => None,
        },
        |view| {
            view.entries.push(PageWaitExplanation {
                observation_key: "later-task-reference".into(),
                request_key: original.request.clone(),
                task: Some(PageWaitTaskReference { task_address: "0000000000000001".into(), execution_context_id: 1 }),
                resource: culprit_model::wait_resources::ObservedWaitResource {
                    kind: culprit_model::wait_resources::WaitResourceKind::MemoryPage,
                    native: NativeIdentity::new("5:1:84"),
                },
                recorded_request: Some(PageWaitRecordedRequest {
                    original: original.original,
                    observed_at: original.observed_at,
                    request: original.request,
                    sql: original.sql,
                    code: original.code,
                    client: original.client,
                }),
                blocking: culprit_mssql_portable::reports::page_waits::PageWaitBlockingParticipation::unavailable(),
                title: "Observed task wait".into(),
                explanation: ReportText::display_only("The later task waited on its recorded resource."),
                investigation: ReportText::display_only("Keep current state separate from earlier context."),
                verify: ReportText::display_only("Compare the same native evidence."),
            });
        },
    );
    report
}

#[test]
fn zero_current_waits_retain_only_the_recorded_context_without_private_receipts_or_unredacted_sql() {
    let original = incident(DefinitionPayload::sql_with_grammar(
        "SELECT recorded_waiter_payload FROM dbo.orders WHERE customer=N'private-literal-canary'",
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    ));
    let report = report(Some(original.clone()));
    let value = compact(&report);
    assert_eq!(value["source_state"], "partial");
    assert_eq!(value["entries_retained"], 0);
    assert_eq!(value["entries"], json!([]));
    let recorded = &value["recorded_incident"];
    assert_eq!(recorded["historical_context"], true);
    assert_eq!(recorded["qualification"], culprit_model::t!("view.page_waits.recorded.qualification"));
    assert_eq!(recorded["observed_at"], original.observed_at);
    assert_eq!(recorded["request"], json!(original.request));
    assert_eq!(recorded["resource"], json!(original.resource));
    assert_eq!(recorded["client"], json!(original.client));
    assert_eq!(recorded["statement"]["availability"], "available");
    assert!(recorded["statement"]["preview"].as_str().unwrap().contains("recorded_waiter_payload"));
    let encoded = serde_json::to_string(&value).unwrap();
    for private in [
        "private-literal-canary",
        "private-original-capture-canary",
        original.original.manifest_sha256.as_str(),
        original.original.source_scope_id.as_str(),
        original.original.batch_id.as_str(),
        original.original.record_id.as_str(),
        original.original.payload_sha256.as_str(),
    ] {
        assert!(!encoded.contains(private), "{private}");
    }
    for field in ["original", "capture", "payload_sha256", "native_key", "current_state", "owner", "target"] {
        assert!(recorded.get(field).is_none(), "{field}");
    }
    for field in ["text", "sha256", "redaction_version"] {
        assert!(recorded["statement"].get(field).is_none(), "{field}");
    }
}

#[test]
fn every_original_statement_unavailability_reason_survives_without_a_preview_or_replacement_text() {
    for reason in [
        PayloadUnavailable::NotCollected,
        PayloadUnavailable::Missing,
        PayloadUnavailable::Restricted,
        PayloadUnavailable::Encrypted,
        PayloadUnavailable::Oversized,
        PayloadUnavailable::RedactionFailed,
        PayloadUnavailable::SourceUnavailable,
    ] {
        let report = report(Some(incident(DefinitionPayload::Unavailable { reason })));
        let value = compact(&report);
        assert_eq!(value["entries_retained"], 0);
        let statement = &value["recorded_incident"]["statement"];
        assert_eq!(statement, &json!({"availability":"unavailable","reason":reason}));
        assert!(statement.get("preview").is_none());
        assert!(statement.get("preview_truncated").is_none());
    }
}

#[test]
fn the_batch_of_a_recorded_request_is_never_exported_as_its_statement() {
    let batch = DefinitionPayload::from_redacted_text("UPDATE dbo.batch_canary SET total = ?".into());
    let code = RequestCode {
        identity: CodeIdentity::new(NativeIdentity::new("private-handle-canary")),
        content: CodeContent::Batch { text: batch },
        phase: CodePhase::Ended,
    };
    let mut recorded = incident(DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing });
    recorded.code = Some(code);
    let value = compact(&report(Some(recorded)));
    let context = &value["recorded_incident"];
    assert_eq!(context["statement"], json!({"availability":"unavailable","reason":"missing"}));
    assert_eq!((&context["code"]["phase"], &context["code"]["kind"]), (&json!("ended"), &json!("batch")));
    assert!(context["code"]["text"]["preview"].as_str().unwrap().contains("dbo.batch_canary"));
    assert!(!value.to_string().contains("private-handle-canary"));
}

#[test]
fn recorded_statement_previews_bound_unicode_without_exporting_the_remaining_body() {
    for characters in [511_usize, 512, 513, 100_000] {
        // The last bracketed name ends at the tested width, or just beyond the
        // granted preview. Each identifier remains within the grammar's byte limit.
        let prefix = format!("SELECT {}", "name, ".repeat(82));
        let end = characters.min(513);
        let name = "界🦀".chars().cycle().take(end - prefix.len() - 2).collect::<String>();
        let tail = ",additional_field".chars().cycle().take(characters - end).collect::<String>();
        let text = format!("{prefix}[{name}]{tail}");
        assert_eq!(text.chars().count(), characters);
        let original = incident(DefinitionPayload::sql_with_grammar(
            &text,
            culprit_portable_roster::builtin_roster()
                .require(&culprit_portable_roster::engine_ids::MSSQL)
                .unwrap()
                .grammar(),
        ));
        let report = report(Some(original));
        let value = compact(&report);
        let statement = &value["recorded_incident"]["statement"];
        let preview = statement["preview"].as_str().unwrap();
        assert_eq!(preview.chars().count(), characters.min(512));
        assert!(text.starts_with(preview));
        assert_eq!(statement["preview_truncated"], characters > 512);
        if characters > 512 {
            assert!(!preview.contains(']'));
            assert!(!serde_json::to_string(&value).unwrap().contains(&text));
        } else {
            assert_eq!(preview, text);
        }
    }
}

#[test]
fn missing_original_context_does_not_become_a_current_request_or_an_invented_recorded_incident() {
    let report = report(None);
    let value = compact(&report);
    assert!(value["recorded_incident"].is_null());
    assert_eq!(value["entries_retained"], 0);
    assert_eq!(value["entries"], json!([]));
    assert_eq!(value["summary"], culprit_model::t!("view.page_waits.summary.empty"));
}

#[test]
fn task_request_context_has_an_earlier_clock_and_bounded_sql_without_receipts_or_a_wait_resource() {
    let text = format!("SELECT {}[最終列] FROM private_tail", "[界], ".repeat(120));
    let report = task_report(DefinitionPayload::sql_with_grammar(
        &text,
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    ));
    let original = report
        .sections
        .engine_reports()
        .find_map(|own| match own {
            culprit_core::EngineReport::Mssql(culprit_mssql::own_reports::MssqlReport::PageWaits(v)) => {
                Some(v.as_ref())
            }
            _ => None,
        })
        .unwrap()
        .entries[0]
        .recorded_request
        .as_ref()
        .unwrap();
    let value = compact(&report);
    assert!(value["recorded_incident"].is_null());
    let entry = &value["entries"][0];
    assert_eq!(entry["resource"]["native"]["id"], "5:1:84");
    assert_eq!(entry["task"]["execution_context_id"], 1);
    let context = &entry["recorded_request"];
    assert_eq!(context["historical_context"], true);
    assert_eq!(context["observed_at"], original.observed_at);
    assert_eq!(context["qualification"], culprit_model::t!("view.page_waits.recorded_request.qualification"));
    assert_eq!(context["request"], json!(original.request));
    assert_eq!(context["client"], json!(original.client));
    assert_eq!(context["statement"]["preview"].as_str().unwrap().chars().count(), 512);
    assert_eq!(context["statement"]["preview_truncated"], true);
    for field in ["resource", "original", "capture", "current_state", "owner", "target"] {
        assert!(context.get(field).is_none(), "{field}");
    }
    let encoded = serde_json::to_string(&value).unwrap();
    for private in [
        "private_tail",
        "private-original-capture-canary",
        original.original.manifest_sha256.as_str(),
        original.original.source_scope_id.as_str(),
        original.original.batch_id.as_str(),
        original.original.record_id.as_str(),
        original.original.payload_sha256.as_str(),
    ] {
        assert!(!encoded.contains(private), "{private}");
    }
}

#[test]
fn shared_page_waits_name_the_client_and_its_requests_and_withhold_reasons_and_values() {
    let original = incident(DefinitionPayload::sql_with_grammar(
        "SELECT recorded_waiter_payload FROM dbo.orders WHERE customer=N'private-literal-canary'",
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    ));
    let incident_report = report(Some(original.clone()));
    let redacted_incident = compact_redacted(&incident_report);
    assert_eq!(redacted_incident["source_state"], "partial");
    assert!(redacted_incident["source_reason"].is_null());
    assert_eq!(redacted_incident["recorded_incident"]["client"], json!(original.client));
    assert_eq!(redacted_incident["recorded_incident"]["observed_at"], original.observed_at);
    let incident_encoded = serde_json::to_string(&redacted_incident).unwrap();
    for name in ["original-login-generation", "original-request-generation", "5:1:42"] {
        assert!(incident_encoded.contains(name), "redacted recorded_incident hides `{name}`");
    }
    for secret in ["Current page visibility is partial.", "private-literal-canary"] {
        assert!(!incident_encoded.contains(secret), "redacted recorded_incident leaked `{secret}`");
    }

    let task = task_report(DefinitionPayload::sql_with_grammar(
        "SELECT earlier_marker WHERE secret = 'top-secret'",
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    ));
    let redacted_task = compact_redacted(&task);
    let shown = &redacted_task["entries"][0]["recorded_request"]["client"];
    assert_eq!(shown["application"], "observed-app");
    assert_eq!(shown["user"], "observed-user");
    assert_eq!(shown["host"], "observed-host");
    assert_eq!(redacted_task["entries"][0]["task"]["execution_context_id"], 1);
    let task_encoded = serde_json::to_string(&redacted_task).unwrap();
    for name in ["original-login-generation", "original-request-generation", "0000000000000001", "5:1:84"] {
        assert!(task_encoded.contains(name), "redacted task page_wait hides `{name}`");
    }
    assert!(!task_encoded.contains("top-secret"), "{task_encoded}");
}

#[test]
fn every_earlier_task_statement_reason_stays_explicit_without_a_replacement_sql_payload() {
    for reason in [
        PayloadUnavailable::Missing,
        PayloadUnavailable::Restricted,
        PayloadUnavailable::Encrypted,
        PayloadUnavailable::Oversized,
        PayloadUnavailable::RedactionFailed,
        PayloadUnavailable::NotCollected,
        PayloadUnavailable::SourceUnavailable,
    ] {
        let report = task_report(DefinitionPayload::Unavailable { reason });
        let value = compact(&report);
        assert_eq!(
            value["entries"][0]["recorded_request"]["statement"],
            json!({"availability":"unavailable","reason":reason})
        );
    }
}

#[test]
fn an_unbound_task_request_does_not_synthesize_an_earlier_context_or_discard_the_wait() {
    let mut report = task_report(DefinitionPayload::sql_with_grammar(
        "SELECT earlier_marker",
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    ));
    report.edit_fixture(
        |s| match s {
            culprit_core::ReportSection::Engine {
                detail: culprit_core::EngineReport::Mssql(culprit_mssql::own_reports::MssqlReport::PageWaits(value)),
                ..
            } => Some(value),
            _ => None,
        },
        |detail| {
            detail.entries[0].recorded_request = None;
        },
    );
    let value = compact(&report);
    assert!(value["entries"][0]["recorded_request"].is_null());
    assert_eq!(value["entries"][0]["resource"]["native"]["id"], "5:1:84");
    assert_eq!(value["entries"][0]["task"]["execution_context_id"], 1);
    assert!(!serde_json::to_string(&value).unwrap().contains("earlier_marker"));
}

#[test]
fn nobody_sees_the_password_in_a_stored_clients_name() {
    let mut original = incident(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    original.client.as_mut().unwrap().application = Some(stored_client());
    let report = report(Some(original));
    for waits in [compact(&report), compact_redacted(&report)] {
        assert_eq!(waits["recorded_incident"]["client"]["application"], SHOWN_CLIENT);
    }
}
