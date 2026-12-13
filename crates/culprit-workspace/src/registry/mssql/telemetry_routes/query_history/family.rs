use super::*;
use culprit_model::{error_detail::CollectionStop, plan::DefinitionPayload};
use culprit_protocol::{SourceShutdown, TelemetryStream};

fn reference() -> NativeRow {
    let mut fields = summary_identity_fields();
    fields.push(("replica_group_id", Val::Int(1)));
    extend(&runtime_row(2000), &fields)
}

fn replies(query: NativeRow, availability: i64) -> Replies {
    let mut replies = description_rows();
    let Ok(settings) = &mut replies[3] else { panic!("native settings") };
    settings[0] = replace(&settings[0], &[("variants", Val::Int(availability))]);
    replies[6] = Ok(vec![NativeRow::of(&[("plan_id", Val::Int(4))])]);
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

async fn referenced_source(
    query: NativeRow,
    availability: i64,
) -> (Box<dyn TelemetrySource>, CollectionDescription, Arc<ReadTrace>) {
    let (mut source, trace) = source(replies(query, availability), &request(), None);
    let description = source.describe().await.unwrap();
    let runtime = source.read_page(TelemetryStream::QueryRuntime, None).await.unwrap();
    assert!(matches!(runtime, CollectionRead::Page { records, next_cursor: None } if records.len() == 1));
    let waits = source.read_page(TelemetryStream::QueryWaits, None).await.unwrap();
    assert!(matches!(waits, CollectionRead::Page { records, next_cursor: None } if records.is_empty()));
    (source, description, trace)
}

#[tokio::test]
async fn family_is_exported_with_the_original_child_definition_without_parent_runtime_or_an_extra_read() {
    let (mut source, description, trace) =
        referenced_source(variant_definition_row("SELECT N'private-value'"), 1).await;
    assert_eq!(description.query_history().unwrap().native_properties["variant_families"], "native_view_readable");
    let CollectionRead::Page { records, next_cursor: None } =
        source.read_page(TelemetryStream::QueryDefinitions, None).await.unwrap()
    else {
        panic!("complete bounded query dictionary")
    };
    assert_eq!(records.len(), 1, "family metadata must not add a parent query definition");
    let TelemetryRecord::QueryDefinition(definition) = &records[0] else { panic!("query definition") };
    assert!(definition.is_valid());
    let family = definition.variant_family.as_ref().unwrap();
    assert_eq!(family.variant, definition.identity);
    assert_eq!(family.parent.query_id, "1");
    assert_eq!(family.dispatcher.plan_id, "2");
    let DefinitionPayload::Available { text, .. } = &definition.sql else { panic!("bounded redacted SQL") };
    assert!(!text.contains("private-value"));
    assert_eq!(source.query_count(), 14, "existing pressure, length and payload reads contain all family metadata");
    let sql = trace_sql(&trace);
    assert!(sql[13].contains("v.query_variant_query_id=ids.id"));
    assert!(!sql[13].contains("query_store_runtime_stats"));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unsupported_and_unverified_visibility_remain_distinct_and_do_not_query_the_relationship_view() {
    for (availability, property) in [(0, "unsupported_native_version"), (2, "visibility_unverified")] {
        let (mut source, description, trace) = referenced_source(definition_row("SELECT 1"), availability).await;
        assert_eq!(description.query_history().unwrap().native_properties["variant_families"], property);
        let CollectionRead::Page { records, .. } =
            source.read_page(TelemetryStream::QueryDefinitions, None).await.unwrap()
        else {
            panic!("dictionary without unavailable optional metadata")
        };
        assert!(matches!(&records[0], TelemetryRecord::QueryDefinition(query) if query.variant_family.is_none()));
        assert!(!trace_sql(&trace)[13].contains("sys.query_store_query_variant"));
        assert_eq!(source.query_count(), 14);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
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
        let (mut source, _, _) = referenced_source(replace(&variant_definition_row("SELECT 1"), &changes), 1).await;
        let result = source.read_page(TelemetryStream::QueryDefinitions, None).await.unwrap();
        assert!(matches!(result, CollectionRead::Stopped(CollectionStop::SourceChanged)));
        assert!(source.read_page(TelemetryStream::PlanDefinitions, None).await.is_err());
        assert_eq!(source.query_count(), 14);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
