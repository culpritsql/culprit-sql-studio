use super::super::tests::{context, granted_policy, redacted_policy};
use super::*;
use culprit_model::{LocalizedText, SourceOutcome, SourceState};

fn report(entries: usize) -> FullTextPopulationReport {
    let original = json!({
        "context": context(),
        "target": {
            "table": {"database_id": 7, "object_id": 100, "created_without_offset": "2020-01-01T00:00:00.000"},
            "table_modified_without_offset": "2020-01-01T00:00:00.000",
            "catalog_id": 2,
            "unique_index_id": 1,
        },
        "metadata": {"observed_at": "2020-01-01T00:00:00.5Z", "schema": "dbo", "table": null},
    });
    let source = crate::operations::full_text_populations::MSSQL_FULL_TEXT_POPULATIONS_SOURCE;
    let entry = FullTextPopulationEntry {
        observation_key: "private-original-reference".into(),
        position: 1,
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        status: Some(5),
        summary: "Processing".into(),
        metrics: vec![],
    };
    FullTextPopulationReport {
        original: Some(serde_json::from_value(original).unwrap()),
        source: SourceOutcome {
            source: culprit_model::SourceId::parse(source).unwrap(),
            state: SourceState::Partial,
            reason: Some(LocalizedText::engine("the words of the server")),
        },
        read_complete: true,
        native_rows: Some(entries as u32),
        observed_rows: entries as u32,
        title: message!("view.full_text_populations.title").into(),
        summary: "Recorded".into(),
        limitations: vec![],
        investigation: "Look".into(),
        verify: "Check".into(),
        entries: vec![entry; entries],
    }
}

#[test]
fn an_answer_names_the_index_and_shows_five_entries_without_the_key_of_a_row() {
    let value = shown(&report(ENTRY_LIMIT + 2), redacted_policy());
    assert_eq!(
        value["selected_target"],
        json!({
            "database_id": 7, "object_id": 100, "catalog_id": 2, "unique_index_id": 1, "schema": "dbo", "table": null,
        })
    );
    assert_eq!(value["entries"].as_array().unwrap().len(), ENTRY_LIMIT);
    assert_eq!(value["entries_available"], ENTRY_LIMIT + 2);
    assert_eq!(value["entries"][0]["investigation"], "Look");
    for hidden in ["private-original-reference", "private-host.invalid", "the words of the server"] {
        assert!(!value.to_string().contains(hidden), "{hidden}");
    }
    assert_eq!(shown(&report(1), granted_policy())["source_reason"], "the words of the server");
}

#[test]
fn a_text_says_which_index_it_was_and_calls_an_unknown_name_unknown() {
    let text = text(&report(1));
    assert!(text.contains(&format!("dbo.{}", t!("view.full_text_populations.unknown"))), "{text}");
    assert!(text.contains("Processing") && text.contains("Look"));
    assert!(!text.contains("private-host.invalid"));
}
