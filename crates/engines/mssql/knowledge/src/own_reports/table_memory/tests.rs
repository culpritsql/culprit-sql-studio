use super::super::tests::{context, granted_policy, redacted_policy};
use super::*;
use culprit_model::{LocalizedText, SourceOutcome, SourceState};

fn report(reason: Option<LocalizedText>) -> TableMemoryReport {
    let original = json!({
        "context": context(),
        "target": {"database_id": 5, "object_id": 99, "created_without_offset": "2020-01-01T00:00:00.0000000"},
        "metadata": {
            "observed_at": "2020-01-01T00:00:00.5Z",
            "schema": "dbo",
            "name": "Hot",
            "memory_optimized": true,
            "xtp_supported": true,
            "dmv_permission": true,
            "metadata_visible": true,
            "layout_available": true,
        },
    });
    let source = culprit_model::SourceId::parse(crate::operations::table_memory::MSSQL_TABLE_MEMORY_SOURCE).unwrap();
    TableMemoryReport {
        original: Some(serde_json::from_value(original).unwrap()),
        source: SourceOutcome { source, state: SourceState::Partial, reason },
        read_complete: true,
        native_rows: Some(1),
        observed_rows: 1,
        title: message!("view.table_memory.title").into(),
        summary: "Recorded".into(),
        metrics: vec![],
        limitations: vec![],
    }
}

#[test]
fn an_answer_names_the_table_and_the_time_of_its_read_and_no_address() {
    let value = shown(&report(None), redacted_policy());
    assert_eq!(value["selected_target"], json!({"database_id": 5, "object_id": 99, "schema": "dbo", "table": "Hot"}));
    assert_eq!(value["original_read_bounds"], json!({"from": "2020-01-01T00:00:00Z", "until": "2020-01-01T00:00:01Z"}));
    assert_eq!(value["native_availability"]["memory_optimized"], true);
    assert_eq!(value["entries"].as_array().unwrap().len(), 1);
    assert!(!value.to_string().contains("private-host.invalid"));
}

#[test]
fn only_a_reader_with_the_original_sees_why_the_server_refused() {
    let refused = || Some(LocalizedText::engine("the words of the server"));
    assert_eq!(shown(&report(refused()), granted_policy())["source_reason"], "the words of the server");
    assert!(shown(&report(refused()), redacted_policy())["source_reason"].is_null());
}
