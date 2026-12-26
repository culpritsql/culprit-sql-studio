use super::super::tests::{context, granted_policy, redacted_policy};
use super::*;
use crate::catalog::{
    MssqlCatalogAvailability,
    tables::{MssqlFullTextIndex, MssqlTableFullText, TableCatalogOriginal, full_text_report},
};
use culprit_model::{LocalizedText, SourceId, SourceOutcome, SourceState};

fn report(index: Option<MssqlFullTextIndex>, availability: MssqlCatalogAvailability) -> TableFullTextReport {
    let state = MssqlTableFullText { availability, index };
    let key = Some("private-original-reference".into());
    let entry = full_text_report::entry("dbo", "Documents", key, &state).unwrap();
    let source = SourceOutcome {
        source: SourceId::parse(TABLES).unwrap(),
        state: SourceState::Partial,
        reason: Some(LocalizedText::engine("the words of the server")),
    };
    let original = TableCatalogOriginal { context: &context(), native_rows: 9, read_complete: true };
    full_text_report::report(vec![entry; 9], Some(&source), Some(original))
}

#[test]
fn an_answer_shows_five_tables_and_says_unknown_where_the_server_said_nothing() {
    use MssqlCatalogAvailability::{Available, PermissionDenied, Unknown, Unsupported};
    for availability in [Available, Unsupported, PermissionDenied, Unknown] {
        let report = report(None, availability);
        let value = shown(&report, redacted_policy());
        assert_eq!((&value["native_rows"], &value["observed_rows"]), (&json!(9), &json!(9)));
        assert_eq!(value["entries"][0]["summary"], report.entries[0].summary);
        assert_eq!(value["entries"][0]["metrics"], json!([]));
    }
    let index = MssqlFullTextIndex {
        unique_index_id: Some(1),
        catalog_id: Some(3),
        enabled: None,
        change_tracking: None,
        last_crawl_completed: None,
    };
    let report = report(Some(index), Available);
    let value = shown(&report, redacted_policy());
    assert_eq!(value["entries"].as_array().unwrap().len(), ENTRY_LIMIT);
    assert_eq!(value["entries_limited"], true);
    let metrics = value["entries"][0]["metrics"].as_array().unwrap();
    assert!(metrics.iter().all(|metric| metric["text"] == t!("view.database_properties.unknown")));
    assert_eq!(value["entries"][0]["qualification"], report.entries[0].qualification);
    for hidden in ["private-original-reference", "observation_key", "unique_index_id", "the words of the server"] {
        assert!(!value.to_string().contains(hidden), "{hidden}");
    }
    assert_eq!(shown(&report, granted_policy())["source_reason"], "the words of the server");
}
