use super::super::tests::{context, granted_policy, redacted_policy};
use super::*;
use crate::catalog::indexes::{MssqlIndexConfiguration, configuration_report::entry};
use culprit_model::{SourceState, i18n::ReportText};

/// An index with one partition more than a report keeps.
pub(in crate::own_reports) fn configuration() -> MssqlIndexConfiguration {
    let partitions = (1..=17).map(|number: u32| {
        json!({
            "object_id": 100, "index_id": 2, "partition_id": format!("90071992547409{number:02}"),
            "partition_number": number, "hobt_id": format!("90071992547410{number:02}"),
            "data_compression": 2, "data_compression_description": "PAGE",
            "xml_compression": null, "xml_compression_description": null,
        })
    });
    serde_json::from_value(json!({
        "parent_kind": "table",
        "parent_object": {"database_id": 5, "object_id": 100, "created_without_offset": "2020-01-01T07:00:00.123"},
        "parent_schema": "dbo", "parent_name": "Orders", "parent_modified_without_offset": "2020-01-01T07:01:00.123",
        "index_id": 2, "name": "ix_orders", "type_code": 2,
        "options": {
            "fill_factor_availability": "available", "fill_factor": 0,
            "padded_availability": "available", "padded": false,
            "ignore_duplicate_key_availability": "available", "ignore_duplicate_key": false,
            "allow_row_locks_availability": "available", "allow_row_locks": true,
            "allow_page_locks_availability": "available", "allow_page_locks": true,
        },
        "partition_identity_availability": "available",
        "data_compression_availability": "available", "data_compression_description_availability": "available",
        "xml_compression_availability": "unsupported", "xml_compression_description_availability": "unsupported",
        "partitions_complete": false, "partitions": partitions.collect::<Vec<_>>(),
    }))
    .unwrap()
}

fn report() -> IndexConfigurationReport {
    let entry = entry(&configuration(), Some("private-original-reference")).unwrap();
    IndexConfigurationReport {
        context: Some(context()),
        source_state: Some(SourceState::Partial),
        source_reason: Some(ReportText::display_only("the words of the server")),
        observed_rows: 4,
        entries: vec![entry; 4],
        ..unavailable(&message!("view.index_configuration.partial"))
    }
}

#[test]
fn an_answer_shows_three_indexes_with_eight_partitions_and_says_how_many_there_are() {
    let report = report();
    let value = shown(&report, redacted_policy());
    assert_eq!((&value["returned_rows"], &value["entries_limited"]), (&json!(ENTRY_LIMIT), &json!(true)));
    assert_eq!(value["read_bounds"]["from"], context().observed_from);
    let entry = &value["entries"][0];
    assert_eq!((&entry["retained_partitions"], &entry["returned_partitions"]), (&json!(17), &json!(PARTITION_LIMIT)));
    assert_eq!((&entry["partitions_limited"], &entry["partitions_complete"]), (&json!(true), &json!(false)));
    assert_eq!(entry["partitions"].as_array().unwrap().len(), PARTITION_LIMIT);
    assert_eq!(entry["partitions"][0]["partition_id"], report.entries[0].partitions[0].partition_id);
    for hidden in ["private-original-reference", "observation_key", "private-host", "the words of the server"] {
        assert!(!value.to_string().contains(hidden), "{hidden}");
    }
    assert_eq!(shown(&report, granted_policy())["source_reason"], "the words of the server");
}

#[test]
fn the_text_names_the_partitions_that_it_leaves_out() {
    let words = text(&report());
    assert!(words.contains(&t!("view.index_configuration.presentation_limited", shown = ENTRY_LIMIT, total = 4)));
    let limited = t!("view.index_configuration.partition_presentation_limited", shown = PARTITION_LIMIT, total = 17);
    assert_eq!(words.matches(&limited).count(), ENTRY_LIMIT);
    assert!(!words.contains("private-original-reference"));
}
