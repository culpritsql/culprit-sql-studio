use super::super::index_configuration;
use super::super::tests::{granted_policy, redacted_policy};
use super::*;
use crate::{catalog::indexes::MssqlIndexedViewCatalog, test_support::indexed_views::view};
use culprit_model::{LocalizedText, SourceState};

/// Four indexes of views in a scan whose read stopped early. The first one has more columns than an answer shows.
fn report() -> IndexedViewsReport {
    let source = SourceOutcome {
        source: culprit_model::SourceId::parse(INDEXES).unwrap(),
        state: SourceState::Partial,
        reason: Some(LocalizedText::engine("the words of the server")),
    };
    let catalog = MssqlIndexedViewCatalog {
        source: source.clone(),
        retained_index_rows: Some(9),
        parent_prefix_complete: false,
        indexes: vec![view()],
    };
    let mut report = current(&crate::ID, &[source], &catalog).unwrap();
    report.entries = vec![report.entries[0].clone(); ENTRY_LIMIT + 1];
    let columns = (1..=9).map(|id| {
        json!({
            "column_id": id, "index_column_id": id, "name": format!("view_column_{id}"),
            "key_ordinal": id, "descending": false, "included": false,
        })
    });
    report.entries[0].columns = columns.map(|column| serde_json::from_value(column).unwrap()).collect();
    let configuration = index_configuration::tests::configuration();
    report.entries[0].configuration =
        Some(Box::new(crate::catalog::indexes::configuration_report::entry(&configuration, None).unwrap()));
    report
}

#[test]
fn an_answer_names_three_indexes_and_eight_columns_and_hides_the_words_of_the_server() {
    let report = report();
    let value = shown(&report, redacted_policy());
    assert_eq!((&value["returned_entries"], &value["entries_limited"]), (&json!(ENTRY_LIMIT), &json!(true)));
    assert_eq!((&value["native_index_rows"], &value["historical_context"]), (&json!(9), &json!(false)));
    let entry = &value["entries"][0];
    assert_eq!((&entry["parent_schema"], &entry["parent_name"]), (&json!("reporting"), &json!("Revenue")));
    assert_eq!((&entry["returned_columns"], &entry["columns_limited"]), (&json!(COLUMN_LIMIT), &json!(true)));
    assert_eq!(entry["columns"][7]["name"], "view_column_8");
    assert_eq!(entry["configuration"]["retained_partitions"], 17);
    assert_eq!(entry["usage"], json!(MssqlIndexUsage::NotCollected));
    assert!(!value.to_string().contains("the words of the server"));
    assert_eq!(shown(&report, granted_policy())["source"]["reason"], json!(report.source.reason));
}

#[test]
fn the_text_says_that_nobody_read_the_use_of_an_index() {
    let words = text(&report());
    assert_eq!(words.matches(&t!("view.indexed_views.usage", state = "not-collected")).count(), ENTRY_LIMIT);
    assert!(words.contains(&t!("view.indexed_views.presentation_limited", shown = ENTRY_LIMIT, total = 4)));
    assert!(!words.contains(&t!("ui.memory_failures.not_reported")));
}
