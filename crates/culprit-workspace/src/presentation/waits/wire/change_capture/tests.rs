use super::*;
use crate::capture_fixtures::cdc::{CdcCase, cdc_evidence};
use crate::reports::fixtures::{ReportFixture, set_section};
use crate::reports::mssql::{CdcReport, ChangeFeedReport};
use culprit_core::Report;
use culprit_model::coverage::SourceState;
use culprit_model::i18n::ReportText;
use culprit_model::sections::change_capture::{ChangeCaptureEntry, ChangeCaptureEntryKind, ChangeCaptureField};

fn scan() -> Report {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json")))
        .unwrap()
}

#[test]
fn withdrawn_history_retains_unknown_scope_without_fabricated_bounds_or_references() {
    let mut scan = scan();
    scan.put_native_fixture(culprit_core::NativeDetail::ChangeFeed(vec![ChangeFeedReport {
        title: culprit_model::message!("view.change_feed.title").into(),
        summary: "Unavailable".into(),
        source_state: SourceState::Unavailable,
        read_complete: false,
        context: None,
        limitations: vec!["Original withheld".into()],
        entries: vec![],
        sources: vec![],
    }]));
    let response = crate::presentation::waits::wire::render_granted_fixture_report(&scan).unwrap();
    let value = &response["change_capture"]["change_feed"][0];
    assert!(value["original_read_bounds"].is_null());
    assert_eq!(value["read_complete"], false);
    assert_eq!(value["source_state"], "unavailable");
    assert_eq!(value["entries_available"], 0);
    assert_eq!(value["historical_context"], true);
}
#[test]
fn compact_fields_remain_nullable_bounded_and_independent_of_private_observation_keys() {
    let field = ChangeCaptureField { key: "native".into(), label: "Native value".into(), value: None };
    let entry = ChangeCaptureEntry {
        source: "history".into(),
        observation_key: "private-original-reference".into(),
        kind: ChangeCaptureEntryKind::Error,
        observed_at: "2020-01-01T00:00:00Z".into(),
        title: ReportText::display_only("Observed error"),
        explanation: ReportText::display_only("Original context"),
        fields: vec![field; 13],
        investigation: ReportText::display_only("Investigate"),
        verify: ReportText::display_only("Verify"),
    };
    let (source, _) = cdc_evidence(CdcCase::ErrorAndProgress);
    let mut scan = scan();
    scan.put_native_fixture(culprit_core::NativeDetail::Cdc(vec![CdcReport {
        title: culprit_model::message!("view.cdc.title").into(),
        summary: "Recorded".into(),
        source_state: SourceState::Partial,
        read_complete: false,
        enabled: None,
        context: Some(source.snapshot_read_context().unwrap()),
        limitations: vec![],
        entries: vec![entry; 7],
        sources: vec![culprit_model::coverage::StateSourceCoverage::unavailable(
            "Native errors".into(),
            culprit_model::error::ErrorCode::PermissionDenied,
            None,
        )],
    }]));
    let response = crate::presentation::waits::wire::render_granted_fixture_report(&scan).unwrap();
    let value = &response["change_capture"]["cdc"][0];
    assert_eq!(value["sources"][0]["error_code"], json!(culprit_model::error::ErrorCode::PermissionDenied));
    assert_eq!(value["entries_available"], 7);
    assert_eq!(value["entries_presented"], 5);
    assert_eq!(value["entries_omitted"], 2);
    assert_eq!(value["original_read_bounds"], json!({"from": "2020-01-01T00:00:00Z", "until": "2020-01-01T00:00:01Z"}));
    assert_eq!(
        value["entries"][0],
        json!({
            "title": "Observed error",
            "explanation": "Original context",
            "kind": "error",
            "observed_at": "2020-01-01T00:00:00Z",
            "fields_available": 13,
            "fields": vec![json!({"key": "native", "label": "Native value", "value": null}); 8],
            "investigation": "Investigate",
            "verify": "Verify",
        })
    );
    let encoded = value.to_string();
    assert!(!encoded.contains("private-original-reference"));
    assert!(!encoded.contains("original.invalid"));
}

#[test]
fn the_explicit_family_group_preserves_absent_and_empty_children_without_legacy_aliases() {
    let snapshot: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&snapshot.server.engine).unwrap();
    let mut report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, engine).unwrap();
    report.put_native_fixture(culprit_core::NativeDetail::Cdc(vec![]));
    set_section!(report, Native::ChangeFeed, None);
    let mut response = json!({});
    let engine = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    super::super::write_prepared(&mut response, &report.sections, SqlDisclosure::redacted(engine));
    assert_eq!(response, json!({"change_capture":{"cdc":[]}}));
    assert!(response.get("cdc").is_none() && response.get("change_feed").is_none());
    assert!(response["change_capture"].get("change_feed").is_none());
}

#[test]
fn a_shared_change_capture_keeps_names_and_bounds_and_withholds_free_text() {
    let entry = ChangeCaptureEntry {
        source: "history".into(),
        observation_key: "private-original-reference".into(),
        kind: ChangeCaptureEntryKind::Error,
        observed_at: "2020-01-01T00:00:00Z".into(),
        title: ReportText::display_only("CANARY_CDC_TITLE"),
        explanation: ReportText::display_only("CANARY_CDC_ERROR_TEXT"),
        fields: vec![
            ChangeCaptureField { key: "table".into(), label: "Table".into(), value: Some("secret_orders".into()) },
            ChangeCaptureField { key: "error_count".into(), label: "Errors".into(), value: Some("42".into()) },
        ],
        investigation: culprit_model::message!("view.cdc.error.investigate").into(),
        verify: ReportText::display_only("CANARY_CDC_VERIFY"),
    };
    let (source, _) = cdc_evidence(CdcCase::ErrorAndProgress);
    let mut scan = scan();
    scan.put_native_fixture(culprit_core::NativeDetail::Cdc(vec![CdcReport {
        title: culprit_model::message!("view.cdc.title").into(),
        summary: "Recorded".into(),
        source_state: SourceState::Partial,
        read_complete: false,
        enabled: None,
        context: Some(source.snapshot_read_context().unwrap()),
        limitations: vec![],
        entries: vec![entry],
        sources: vec![culprit_model::coverage::StateSourceCoverage::unavailable(
            "Native errors".into(),
            culprit_model::error::ErrorCode::PermissionDenied,
            None,
        )],
    }]));
    let response = super::super::redacted_sections(&scan);
    let value = &response["change_capture"]["cdc"][0];
    assert_eq!(value["sources"][0]["error_code"], json!(culprit_model::error::ErrorCode::PermissionDenied));
    assert_eq!(value["entries"][0]["observed_at"], "2020-01-01T00:00:00Z");
    assert_eq!(value["entries"][0]["fields"][1]["value"], "42");
    assert_eq!(value["entries"][0]["investigation"], culprit_model::t!("view.cdc.error.investigate"));
    let encoded = value.to_string();
    assert!(encoded.contains("secret_orders"), "{encoded}");
    // The key of the original row stays on the original, for every reader.
    for secret in ["CANARY_CDC_TITLE", "CANARY_CDC_ERROR_TEXT", "CANARY_CDC_VERIFY", "private-original-reference"] {
        assert!(!encoded.contains(secret), "redacted change_capture leaked `{secret}`");
    }
}
