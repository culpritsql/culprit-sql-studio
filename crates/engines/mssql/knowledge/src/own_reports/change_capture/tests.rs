use super::super::tests::{context, granted_policy, redacted_policy};
use super::*;
use culprit_model::{error::ErrorCode, i18n::ReportText, sections::change_capture::ChangeCaptureEntryKind};

fn entry(fields: Vec<ChangeCaptureField>) -> ChangeCaptureEntry {
    ChangeCaptureEntry {
        source: "history".into(),
        observation_key: "private-original-reference".into(),
        kind: ChangeCaptureEntryKind::Error,
        observed_at: "2020-01-01T00:00:00Z".into(),
        title: ReportText::display_only("Observed error"),
        explanation: ReportText::display_only("Original context"),
        fields,
        investigation: message!("view.cdc.error.investigate").into(),
        verify: ReportText::display_only("Verify"),
    }
}

fn field(key: &str, value: Option<&str>) -> ChangeCaptureField {
    ChangeCaptureField { key: key.into(), label: "Native value".into(), value: value.map(str::to_owned) }
}

fn cdc(entries: Vec<ChangeCaptureEntry>) -> CdcReport {
    CdcReport {
        title: message!("view.cdc.title").into(),
        summary: "Recorded".into(),
        source_state: SourceState::Partial,
        read_complete: false,
        enabled: None,
        context: Some(context()),
        limitations: vec![],
        entries,
        sources: vec![StateSourceCoverage::unavailable("Native errors".into(), ErrorCode::PermissionDenied, None)],
    }
}

#[test]
fn a_history_that_was_withdrawn_names_no_time_and_counts_no_entry() {
    let report = change_feed::unavailable(&message!("view.change_capture.history.invalid"));
    let value = shown(&report, granted_policy());
    assert!(value["original_read_bounds"].is_null());
    assert_eq!(value["read_complete"], false);
    assert_eq!(value["source_state"], "unavailable");
    assert_eq!(value["entries_available"], 0);
    assert_eq!(value["historical_context"], true);
}

#[test]
fn an_answer_has_five_entries_with_eight_fields_and_no_key_of_a_row() {
    let report = cdc(vec![entry(vec![field("native", None); 13]); 7]);
    let value = shown(&report, granted_policy());
    assert_eq!(value["sources"][0]["error_code"], json!(ErrorCode::PermissionDenied));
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
            "investigation": t!("view.cdc.error.investigate"),
            "verify": "Verify",
        })
    );
    let encoded = value.to_string();
    assert!(!encoded.contains("private-original-reference") && !encoded.contains("private-host.invalid"));
}

#[test]
fn a_shared_answer_keeps_names_numbers_and_our_words_and_withholds_the_words_of_the_server() {
    let fields = vec![field("table", Some("secret_orders")), field("error_count", Some("42"))];
    let value = shown(&cdc(vec![entry(fields)]), redacted_policy());
    assert_eq!(value["entries"][0]["observed_at"], "2020-01-01T00:00:00Z");
    assert_eq!(value["entries"][0]["fields"][0]["value"], "secret_orders");
    assert_eq!(value["entries"][0]["fields"][1]["value"], "42");
    assert_eq!(value["entries"][0]["investigation"], t!("view.cdc.error.investigate"));
    for hidden in ["Observed error", "Original context", "Verify", "private-original-reference"] {
        assert!(!value.to_string().contains(hidden), "{hidden}");
    }
}
