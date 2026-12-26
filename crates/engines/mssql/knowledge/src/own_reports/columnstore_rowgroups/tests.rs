use super::super::tests::{context, granted_policy, redacted_policy};
use super::*;
use culprit_model::{LocalizedText, SourceOutcome, SourceState, message};
use culprit_mssql_portable::{plan::MssqlObjectIdentity, reports::columnstore::MssqlColumnstoreTarget};

fn report(entries: usize) -> ColumnstoreRowgroupReport {
    let created = "2019-01-01T00:00:00.000";
    let entry = ColumnstoreRowgroupEntry {
        observation_key: "private-original-reference".into(),
        title: "Row group 0".into(),
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        partition_number: 1,
        row_group_id: 0,
        state: 3,
        metrics: vec![],
    };
    ColumnstoreRowgroupReport {
        context: context(),
        target: MssqlColumnstoreTarget {
            table: MssqlObjectIdentity { database_id: 7, object_id: 100, created_without_offset: created.into() },
            index_id: 1,
            table_modified_without_offset: created.into(),
            partition_number: Some(1),
        },
        source: SourceOutcome {
            source: culprit_model::SourceId::parse(crate::columnstore_rowgroups::SOURCE).unwrap(),
            state: SourceState::Partial,
            reason: Some(LocalizedText::engine("the words of the server")),
        },
        read_complete: true,
        native_rows: entries as u32,
        observed_rows: entries as u32,
        title: message!("view.columnstore_rowgroups.title").into(),
        summary: "Recorded".into(),
        limitations: vec![],
        investigation: "Look".into(),
        verify: "Check".into(),
        entries: vec![entry; entries],
    }
}

#[test]
fn an_answer_names_the_index_that_was_asked_for_and_shows_five_row_groups_without_their_keys() {
    let value = shown(&report(ENTRY_LIMIT + 2), redacted_policy());
    assert_eq!(
        value["selected_target"],
        json!({"database_id": 7, "object_id": 100, "index_id": 1, "partition_number": 1})
    );
    assert_eq!(value["entries"].as_array().unwrap().len(), ENTRY_LIMIT);
    assert_eq!(value["entries_available"], ENTRY_LIMIT + 2);
    assert_eq!(value["entries"][0]["investigation"], "Look");
    for hidden in ["private-original-reference", "private-host.invalid", "the words of the server"] {
        assert!(!value.to_string().contains(hidden), "{hidden}");
    }
    assert_eq!(shown(&report(1), granted_policy())["source_reason"], "the words of the server");
}
