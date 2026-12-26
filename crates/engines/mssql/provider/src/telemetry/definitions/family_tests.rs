//! Native family facts use the existing referenced-definition reader and exact original child lifetime.
use crate::read::{Parameter, ReadResult};
use crate::resources::test_support::{FakeRead, replace};
use crate::telemetry::history_tests::{description_rows, history_reader};
use crate::telemetry::query_history::HistoryReader;
use crate::value::{Rec, Val};
use culprit_model::plan::DefinitionPayload;
use culprit_mssql_knowledge::query_store::reads::fixture::variant_definition_row;
use culprit_mssql_knowledge::query_store::reads::fixture::{definition_row, runtime_row, summary_row};
use culprit_mssql_knowledge::query_store::reads::history::fixture::pressure;
use culprit_mssql_knowledge::query_store::{
    definitions::StoredDefinition,
    history::{HistoryMetadata, HistoryPage, HistoryRow},
};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown, TelemetryStream};
use culprit_read::NativeHistoryCapture;

fn with_fields(base: &Rec, extra: &[(&str, Val)]) -> Rec {
    let mut fields = base
        .columns()
        .filter(|(name, _)| !extra.iter().any(|(key, _)| key == name))
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    fields.extend(extra.iter().cloned());
    Rec::of(&fields)
}

fn reference() -> Rec {
    let identity = summary_row();
    let fields = identity
        .columns()
        .filter(|(name, _)| {
            matches!(
                *name,
                "query_id"
                    | "context_settings_id"
                    | "object_id"
                    | "query_hash"
                    | "query_initial_compile_at"
                    | "definition_plan_id"
                    | "plan_hash"
                    | "plan_initial_compile_at"
            )
        })
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    with_fields(&replace(&runtime_row(2000), &[("replica_group_id", Val::Int(1))]), &fields)
}

fn lengths(row: &Rec) -> Rec {
    Rec::of(
        &row.columns()
            .filter(|(name, _)| matches!(*name, "id" | "source_bytes"))
            .map(|(name, value)| (name, value.clone()))
            .collect::<Vec<_>>(),
    )
}

fn replies(query: Rec, availability: i64) -> Vec<ReadResult<Vec<Rec>>> {
    let mut replies = description_rows();
    let Ok(settings) = &mut replies[3] else { panic!("native settings") };
    settings[0] = replace(&settings[0], &[("variants", Val::Int(availability))]);
    replies[6] = Ok(vec![Rec::of(&[("plan_id", Val::Int(4))])]);
    replies.extend([
        Ok(vec![pressure()]),
        Ok(vec![reference()]),
        Ok(vec![pressure()]),
        Ok(vec![]),
        Ok(vec![pressure()]),
        Ok(vec![lengths(&query)]),
        Ok(vec![query]),
    ]);
    replies
}

async fn referenced_reader(query: Rec, availability: i64) -> (HistoryReader<FakeRead>, HistoryMetadata) {
    let mut reader = history_reader(
        FakeRead::new(replies(query, availability)),
        CollectionBudget::default(),
        "fixture.invalid".into(),
        1433,
    )
    .unwrap();
    let metadata = reader.observe().await.unwrap();
    let runtime = reader.read_page(TelemetryStream::QueryRuntime, None).await.unwrap();
    assert!(matches!(runtime, HistoryPage::Page { records, next_cursor: None } if records.len() == 1));
    let waits = reader.read_page(TelemetryStream::QueryWaits, None).await.unwrap();
    assert!(matches!(waits, HistoryPage::Page { records, next_cursor: None } if records.is_empty()));
    (reader, metadata)
}

#[tokio::test]
async fn family_is_exported_with_the_original_child_definition_without_parent_runtime_or_an_extra_read() {
    let (mut reader, metadata) = referenced_reader(variant_definition_row("SELECT N'private-value'"), 1).await;
    assert_eq!(metadata.settings.native_properties()["variant_families"], "native_view_readable");
    let HistoryPage::Page { records, next_cursor: None } =
        reader.read_page(TelemetryStream::QueryDefinitions, None).await.unwrap()
    else {
        panic!("complete bounded query dictionary")
    };
    assert_eq!(records.len(), 1, "family metadata must not add a parent query definition");
    let HistoryRow::Definition(StoredDefinition::Query(definition)) = &records[0] else { panic!("query definition") };
    let family = definition.variant_family.as_ref().unwrap();
    assert_eq!(family.variant, definition.identity);
    assert_eq!(family.parent.query_id, "1");
    assert_eq!(family.dispatcher.plan_id, "2");
    let DefinitionPayload::Available { text, .. } = &definition.sql else { panic!("bounded redacted SQL") };
    assert!(!text.contains("private-value"));
    assert_eq!(reader.query_count(), 14, "existing pressure, length and payload reads contain all family metadata");
    let payload = &reader.read.session().calls[13];
    assert!(payload.sql.contains("f.query_variant_query_id=ids.id"));
    assert!(!payload.sql.contains("query_store_runtime_stats"));
    assert_eq!(payload.parameters[0], Parameter::Integer(3));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unsupported_and_unverified_visibility_remain_distinct_and_do_not_query_the_relationship_view() {
    for (availability, property) in [(0, "unsupported_native_version"), (2, "visibility_unverified")] {
        let (mut reader, metadata) = referenced_reader(definition_row("SELECT 1"), availability).await;
        assert_eq!(metadata.settings.native_properties()["variant_families"], property);
        let HistoryPage::Page { records, .. } =
            reader.read_page(TelemetryStream::QueryDefinitions, None).await.unwrap()
        else {
            panic!("dictionary without unavailable optional metadata")
        };
        assert!(matches!(
            &records[0],
            HistoryRow::Definition(StoredDefinition::Query(query)) if query.variant_family.is_none()
        ));
        assert!(!reader.read.session().calls[13].sql.contains("sys.query_store_query_variant"));
        assert_eq!(reader.query_count(), 14);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// Query Store can remove the parent or its dispatcher plan first. The variant stays, and nobody knows its family.
#[tokio::test]
async fn a_variant_without_its_parent_or_its_dispatcher_plan_is_a_query_without_a_known_family() {
    let parent =
        ["parent_context_settings_id", "parent_object_id", "parent_query_hash", "parent_query_initial_compile_at"];
    let dispatcher = [
        "dispatcher_query_id",
        "dispatcher_definition_plan_id",
        "dispatcher_plan_hash",
        "dispatcher_plan_initial_compile_at",
    ];
    for gone in [parent, dispatcher] {
        let row = replace(&variant_definition_row("SELECT 1"), &gone.map(|name| (name, Val::Null)));
        let (mut reader, _) = referenced_reader(row, 1).await;
        let HistoryPage::Page { records, .. } =
            reader.read_page(TelemetryStream::QueryDefinitions, None).await.unwrap()
        else {
            panic!("the hour stays")
        };
        let [HistoryRow::Definition(StoredDefinition::Query(query))] = records.as_slice() else { panic!("one query") };
        assert!(query.variant_family.is_none() && query.sql.is_available());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn recycled_or_incomplete_native_family_stops_before_publishing_a_dictionary_page() {
    for changes in [
        vec![("query_initial_compile_at", Val::Text("2020-01-01T06:00:01Z".into()))],
        vec![("family_variant_id", Val::Int(99))],
        vec![("dispatcher_query_id", Val::Int(99))],
        vec![("dispatcher_definition_plan_id", Val::Null)],
        vec![("parent_query_initial_compile_at", Val::Null)],
    ] {
        let (mut reader, _) = referenced_reader(replace(&variant_definition_row("SELECT 1"), &changes), 1).await;
        let error = reader.read_page(TelemetryStream::QueryDefinitions, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(reader.query_count(), 14);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
