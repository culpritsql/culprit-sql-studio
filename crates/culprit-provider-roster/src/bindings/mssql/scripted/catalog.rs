//! Bind the original SQL Server catalog reader to its portable selection and host records.

use culprit_model::Counter;
use culprit_mssql_portable::reports::catalog::{MssqlCatalogAvailability, MssqlIndexUsage};

use super::*;
use crate::mssql::captures::{PagedBinding, prepare_catalog_capture};
use culprit_model::{
    CaptureIdentity,
    catalog::CatalogExpression,
    plan::{DefinitionPayload, PayloadUnavailable, REDACTION_VERSION},
};
use culprit_mssql::{catalog::reads::index_operations::IndexOperations, reads::Paged};
use culprit_mssql_host::native::{CatalogRead, sources};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use culprit_read::{ReadBatch, SnapshotSource};
use native::Catalog;
use scripted::{StreamReply, StreamScript, catalog as native};
mod native_owner;
mod parts;
mod records;
pub(crate) mod scheduled;

type Source = Box<TelemetrySource>;
type Batch = StreamReply<ReadBatch<NativeRow>>;

fn batch(row: NativeRow, complete: bool) -> Batch {
    Ok(ReadBatch { rows: vec![row], complete })
}

fn identity() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("sample".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}

/// `script` has the rows of the catalog.
fn bind(read: Catalog, request: &CollectionRequest, script: StreamScript) -> (Source, Arc<ReadTrace>) {
    let mut request = request.clone();
    request.budget = bounded_budget(read, &request.budget);
    let (script, budget) = (script.with_known_objects(read), request.budget.clone());
    match read {
        Catalog::Listed(read) => {
            let (capture, trace) = script.catalog(read, budget).unwrap();
            let binding = prepare_catalog_capture(&request, read).unwrap();
            (Box::new(SnapshotSource::new(capture, binding, &request).unwrap()), trace)
        }
        Catalog::IndexOperations => {
            let (capture, trace) = script.catalog(Paged::<IndexOperations>::default(), budget).unwrap();
            let binding = PagedBinding::<IndexOperations>::admit(&request).unwrap();
            (Box::new(SnapshotSource::new(capture, binding, &request).unwrap()), trace)
        }
    }
}

fn bounded_budget(read: impl Into<Catalog>, caller: &CollectionBudget) -> CollectionBudget {
    capture_budgets::bounded(read.into().recipe().id, caller)
}

fn catalog_dataset(read: impl Into<Catalog>) -> SnapshotDataset {
    let id = read.into().recipe().id;
    let recipe = crate::mssql::declaration().recipes.into_iter().find(|recipe| recipe.id == id).unwrap();
    let RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset)) = recipe.selector else { panic!("{id}") };
    dataset
}

fn azure_catalog_source(
    read: impl Into<Catalog>,
    row: NativeRow,
    visible: bool,
    final_visible: bool,
    budget: CollectionBudget,
) -> (Source, Arc<ReadTrace>) {
    let read = read.into();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(catalog_dataset(read)),
        budget,
    };
    azure_catalog_capture(read, &request, vec![row], visible, final_visible)
}

fn azure_catalog_capture(
    read: impl Into<Catalog>,
    request: &CollectionRequest,
    rows: Vec<NativeRow>,
    visible: bool,
    final_visible: bool,
) -> (Source, Arc<ReadTrace>) {
    let read = read.into();
    let batches = vec![Ok(ReadBatch { rows, complete: true })];
    bind(
        read,
        request,
        StreamScript { replies: azure_replies(read, visible, final_visible), batches, ..Default::default() },
    )
}

fn azure_replies(read: Catalog, visible: bool, final_visible: bool) -> Replies {
    let metadata_at =
        |at, visible| replace(&native::clock(at), &[("metadata_visibility", Val::Int(i64::from(visible)))]);
    let mut replies = vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![metadata_at("2020-01-01T06:02:00Z", visible)]),
        Ok(vec![native::pressure()]),
    ];
    replies.extend(read.layout().map(Ok));
    // The load, before each data query.
    replies.extend((0..read.statements()).map(|_| Ok(vec![native::pressure()])));
    replies.extend([Ok(vec![identity()]), Ok(vec![metadata_at("2020-01-01T06:02:01Z", final_visible)])]);
    replies
}

#[tokio::test]
async fn index_recipe_uses_the_shared_stream_owner_and_final_coverage() {
    let (mut source, trace) =
        azure_catalog_source(Catalog::IndexOperations, Catalog::IndexOperations.row(), true, true, Default::default());
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("page")
    };
    assert!(next_cursor.is_none());
    assert_eq!(trace.stream_count(), 1);
    let TelemetryRecord::Operational(observation) = &records[0] else { panic!("operational") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlIndexOperations(index),
    )) = &observation.body
    else {
        panic!("index")
    };
    assert!(culprit_mssql::reads::ReadRow::is_valid(index.as_ref()));
    assert_eq!(observation.key, index.identity.key().unwrap());
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(completed.observation.snapshot().unwrap().records, 1);
    let queries = source.query_count();
    assert!(source.finish().await.is_err(), "finalization cannot reread native state");
    assert_eq!(source.query_count(), queries);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn table_capture_shares_native_decoding_and_requires_full_metadata_visibility() {
    for visible in [true, false] {
        let (mut source, trace) = azure_catalog_source(
            CatalogRead::Tables,
            native::row(CatalogRead::Tables),
            visible,
            visible,
            Default::default(),
        );
        if !visible {
            assert_eq!(source.describe().await.err().unwrap().code, culprit_model::error::ErrorCode::PermissionDenied);
            assert_eq!(trace.stream_count(), 0);
            assert!(source.finish().await.is_err());
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
            continue;
        }
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
        else {
            panic!("page")
        };
        assert!(next_cursor.is_none());
        let TelemetryRecord::Operational(observation) = &records[0] else { panic!("operational") };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::mssql::MssqlFact::MssqlTable(table),
        )) = &observation.body
        else {
            panic!("table")
        };
        assert_eq!(table.estimated_rows, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(table.full_text.index.as_ref().unwrap().enabled, Some(false));
        assert_eq!(table.full_text.index.as_ref().unwrap().last_crawl_completed, Some(true));
        assert_eq!(observation.key, table.identity.key().unwrap());
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert_eq!(completed.observation.snapshot().unwrap().records, 1);
        assert_eq!(completed.observation.snapshot().unwrap().sources[0].source, sources::TABLES.name);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn full_text_catalog_availability_survives_original_stream_sealing_without_an_extra_read() {
    for (availability, expected) in [
        (0, MssqlCatalogAvailability::Available),
        (1, MssqlCatalogAvailability::Unsupported),
        (2, MssqlCatalogAvailability::PermissionDenied),
        (3, MssqlCatalogAvailability::Unknown),
    ] {
        let (mut source, trace) = azure_catalog_source(
            CatalogRead::Tables,
            native::without_full_text(availability),
            true,
            true,
            Default::default(),
        );
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
        else {
            panic!("page")
        };
        assert!(next_cursor.is_none());
        let bytes = serde_json::to_vec(&records[0]).unwrap();
        let retained: TelemetryRecord = serde_json::from_slice(&bytes).unwrap();
        let TelemetryRecord::Operational(observation) = retained else { panic!("operational") };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::mssql::MssqlFact::MssqlTable(table),
        )) = observation.body
        else {
            panic!("table")
        };
        assert_eq!(table.full_text.availability, expected);
        assert!(table.full_text.index.is_none());
        assert_eq!(table.estimated_rows, Some(Counter::new(9_007_199_254_740_993)));
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert_eq!(completed.observation.snapshot().unwrap().records, 1);
        assert_eq!(trace.stream_count(), 2);
        assert_eq!(trace.calls().len(), 10);
        assert_eq!(source.query_count(), 10);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn foreign_key_versions_require_complete_metadata_and_seal_the_definition_stream() {
    for visible in [true, false] {
        let (mut source, trace) = azure_catalog_source(
            CatalogRead::ForeignKeys,
            native::row(CatalogRead::ForeignKeys),
            visible,
            visible,
            Default::default(),
        );
        if !visible {
            assert_eq!(source.describe().await.err().unwrap().code, culprit_model::error::ErrorCode::PermissionDenied);
            assert_eq!(trace.stream_count(), 0);
            assert!(source.finish().await.is_err());
        } else {
            let initial = source.describe().await.unwrap();
            let CollectionRead::Page { records, next_cursor } =
                source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
            else {
                panic!("definition page")
            };
            assert!(next_cursor.is_none());
            let TelemetryRecord::ObjectDefinition(definition) = &records[0] else { panic!("definition") };
            assert!(definition.is_valid());
            let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
            let snapshot = completed.observation.snapshot().unwrap();
            assert_eq!(snapshot.records, 1);
            assert_eq!(snapshot.sources[0].source, sources::FOREIGN_KEYS.name);
            assert_eq!(trace.stream_count(), 2);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn catalog_sql_bodies_obey_the_capture_budget_and_the_export_boundary_redacts_injected_text() {
    let roster = culprit_portable_roster::builtin_roster();
    let budget = CollectionBudget { max_sql_bytes: 1024, ..Default::default() };
    let row =
        replace(&native::row(CatalogRead::Columns), &[("default_bytes", Val::Int(2048)), ("default_value", Val::Null)]);
    let (mut source, trace) = azure_catalog_source(CatalogRead::Columns, row, true, true, budget);
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
    else {
        panic!("definition page")
    };
    let TelemetryRecord::ObjectDefinition(record) = &records[0] else { panic!("definition") };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(crate::mssql::MssqlFact::MssqlColumn(
        column,
    ))) = &record.fact
    else {
        panic!("column")
    };
    assert!(matches!(
        column.default.as_ref().unwrap().payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
    ));
    assert!(trace.calls().iter().any(|call| call.sql.contains("DATALENGTH(dc.definition)<=1024")));
    let mut fact = record.fact.clone();
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(crate::mssql::MssqlFact::MssqlColumn(
        column,
    ))) = &mut fact
    else {
        unreachable!()
    };
    let raw = "(N'export-boundary-secret')";
    column.default = Some(CatalogExpression {
        native_sha256: Some(culprit_model::Digest::sha256(raw.as_bytes()).into()),
        payload: DefinitionPayload::Available {
            text: raw.into(),
            sha256: culprit_model::Digest::sha256(raw.as_bytes()),
            redaction_version: REDACTION_VERSION,
            recompile_on_execution: None,
            is_cut: false,
        },
    });
    let record = ObjectDefinitionRecord::new(sources::COLUMNS.name.into(), fact).unwrap();
    let exported = ExportedRecord::new_in(
        &initial,
        &CaptureIdentity { observation_id: "fixture".into(), revision: None },
        TelemetryRecord::ObjectDefinition(record),
        roster.require(&initial.target.engine()).unwrap(),
    )
    .unwrap();
    assert!(!serde_json::to_string(&exported).unwrap().contains("export-boundary-secret"));
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(completed.observation.snapshot().unwrap().records, 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn statistics_capture_keeps_unreadable_properties_explicit_after_native_stream_completion() {
    let row = replace(
        &native::row(CatalogRead::Statistics),
        &[
            ("properties_available", Val::Int(0)),
            ("last_updated_without_offset", Val::Null),
            ("display_updated_at", Val::Null),
            ("rows", Val::Null),
            ("rows_sampled", Val::Null),
            ("steps", Val::Null),
            ("unfiltered_rows", Val::Null),
            ("modification_counter", Val::Null),
        ],
    );
    let (mut source, _) = azure_catalog_source(CatalogRead::Statistics, row, true, true, Default::default());
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("statistics page")
    };
    let TelemetryRecord::Operational(record) = &records[0] else { panic!("observation") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlStatistics(statistics),
    )) = &record.body
    else {
        panic!("statistics")
    };
    assert!(!statistics.properties_available);
    assert!(statistics.rows.is_none() && statistics.modifications.is_none());
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    let snapshot = completed.observation.snapshot().unwrap();
    assert_eq!(snapshot.records, 1);
    assert_eq!(snapshot.sources[0].state, culprit_model::coverage::SourceState::Partial);
    assert!(!snapshot.sources[0].complete_scope);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn index_capture_uses_native_column_identities_and_preserves_counter_availability() {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut source, _) =
        azure_catalog_source(CatalogRead::Indexes, native::row(CatalogRead::Indexes), true, true, Default::default());
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("index page")
    };
    let TelemetryRecord::Operational(record) = &records[0] else { panic!("observation") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlIndex(index),
    )) = &record.body
    else {
        panic!("index")
    };
    assert_eq!(record.key, index.key().unwrap());
    assert_eq!(index.columns[0].name, "owner\u{1f}name");
    let MssqlIndexUsage::Observed(usage) = &index.usage else { panic!("usage") };
    assert_eq!(usage.user_seeks, Some(Counter::new(9_007_199_254_740_993)));
    let exported = ExportedRecord::new_in(
        &initial,
        &CaptureIdentity { observation_id: "fixture".into(), revision: None },
        records[0].clone(),
        roster.require(&initial.target.engine()).unwrap(),
    )
    .unwrap();
    assert!(!serde_json::to_string(&exported).unwrap().contains("private-owner"));
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(completed.observation.snapshot().unwrap().sources[0].source, sources::INDEXES.name);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn losing_metadata_visibility_prevents_a_drained_catalog_from_certifying_complete_scope() {
    let (mut source, _) =
        azure_catalog_source(CatalogRead::Indexes, native::row(CatalogRead::Indexes), true, false, Default::default());
    let initial = source.describe().await.unwrap();
    source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    let snapshot = completed.observation.snapshot().unwrap();
    assert_eq!(snapshot.records, 1, "retain the facts that were read");
    assert_eq!(snapshot.sources[0].state, culprit_model::coverage::SourceState::Partial);
    assert_eq!(snapshot.sources[0].error_code, Some(culprit_model::error::ErrorCode::PermissionDenied));
    assert!(!snapshot.sources[0].complete_scope);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn check_definitions_keep_native_trust_and_body_availability_in_the_definition_stream() {
    let (mut source, _) = azure_catalog_source(
        CatalogRead::CheckConstraints,
        native::row(CatalogRead::CheckConstraints),
        true,
        true,
        Default::default(),
    );
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
    else {
        panic!("definition page")
    };
    let TelemetryRecord::ObjectDefinition(definition) = &records[0] else { panic!("definition") };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlCheckConstraint(constraint),
    )) = &definition.fact
    else {
        panic!("check constraint")
    };
    assert!(constraint.disabled && !constraint.trusted);
    assert!(definition.is_valid());
    assert_eq!(definition.fact.definition_payloads().count(), 1);
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(completed.observation.snapshot().unwrap().sources[0].source, sources::CHECK_CONSTRAINTS.name);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unknown_trigger_events_remain_definitions_with_partial_scope_after_the_stream_is_drained() {
    let roster = culprit_portable_roster::builtin_roster();
    for known in [true, false] {
        let row = if known {
            native::row(CatalogRead::Triggers)
        } else {
            replace(&native::row(CatalogRead::Triggers), &[("insert_event", Val::Null)])
        };
        let (mut source, _) = azure_catalog_source(CatalogRead::Triggers, row, true, true, Default::default());
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
        else {
            panic!("trigger definitions")
        };
        assert!(next_cursor.is_none());
        assert_eq!(records.len(), 1);
        let exported = ExportedRecord::new_in(
            &initial,
            &CaptureIdentity { observation_id: "fixture".into(), revision: None },
            records[0].clone(),
            roster.require(&initial.target.engine()).unwrap(),
        )
        .unwrap();
        assert!(exported.record_id.is_some());
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        let coverage = &completed.observation.snapshot().unwrap().sources[0];
        assert_eq!(coverage.complete_scope, known);
        assert_eq!(coverage.records, 1);
        assert_eq!(
            coverage.state,
            if known {
                culprit_model::coverage::SourceState::Collected
            } else {
                culprit_model::coverage::SourceState::Partial
            }
        );
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn object_metadata_uses_versioned_definitions_and_losing_visibility_keeps_scope_partial() {
    let roster = culprit_portable_roster::builtin_roster();
    for final_visible in [true, false] {
        let (mut source, _) = azure_catalog_source(
            CatalogRead::Objects,
            native::row(CatalogRead::Objects),
            true,
            final_visible,
            Default::default(),
        );
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
        else {
            panic!("objects page")
        };
        assert!(next_cursor.is_none());
        let TelemetryRecord::ObjectDefinition(record) = &records[0] else { panic!("object definition") };
        let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(crate::mssql::MssqlFact::MssqlObject(
            object,
        ))) = &record.fact
        else {
            panic!("native object")
        };
        assert_eq!(object.identity.created_without_offset, "2020-01-01T08:00:00.0030000");
        let mut changed = object.clone();
        changed.modified_without_offset = "2020-01-01T09:01:00.0070000".into();
        let second = ObjectDefinitionRecord::new(
            record.source.clone(),
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(crate::mssql::MssqlFact::MssqlObject(
                changed,
            ))),
        )
        .unwrap();
        assert_eq!(record.key, second.key);
        assert_ne!(record.version, second.version);
        ExportedRecord::new_in(
            &initial,
            &CaptureIdentity { observation_id: "fixture".into(), revision: None },
            records[0].clone(),
            roster.require(&initial.target.engine()).unwrap(),
        )
        .unwrap();
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert_eq!(completed.observation.snapshot().unwrap().sources[0].complete_scope, final_visible);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn an_archived_partition_boundary_has_neither_its_value_nor_a_digest_of_it() {
    let roster = culprit_portable_roster::builtin_roster();
    for typed in [true, false] {
        let value = "N'804512'";
        let row = replace(
            &native::row(CatalogRead::Partitions),
            &[
                ("parameter_type", Val::Text("int".into())),
                ("native_value_type", if typed { Val::Text("int".into()) } else { Val::Null }),
                ("boundary_bytes", Val::Int(value.len() as i64 * 2)),
                ("boundary_value", Val::Text(value.into())),
            ],
        );
        let (mut source, _) = azure_catalog_source(CatalogRead::Partitions, row, true, true, Default::default());
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
        else {
            panic!("partition definitions")
        };
        assert!(next_cursor.is_none());
        let exported = ExportedRecord::new_in(
            &initial,
            &CaptureIdentity { observation_id: "fixture".into(), revision: None },
            records[0].clone(),
            roster.require(&initial.target.engine()).unwrap(),
        )
        .unwrap();
        let encoded = serde_json::to_string(&exported).unwrap();
        assert!(!encoded.contains("804512"));
        // The text, its UTF-16 as the server stores it, and the server's binary conversion of an int.
        for text in ["804512", value] {
            let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            for bytes in [text.as_bytes(), &utf16, &804_512_i32.to_be_bytes()] {
                assert!(!encoded.to_ascii_lowercase().contains(&culprit_model::plan::digest(bytes)));
            }
        }
        let TelemetryRecord::ObjectDefinition(definition) = &exported.record else { panic!("partition definition") };
        let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::mssql::MssqlFact::MssqlPartitionBoundary(boundary),
        )) = &definition.fact
        else {
            panic!("partition boundary")
        };
        assert!(boundary.boundary_on_right);
        assert_eq!(boundary.value_identity_complete(), typed);
        let DefinitionPayload::Available { text, .. } = &boundary.display_value.as_ref().unwrap().payload else {
            panic!("number bound")
        };
        assert_eq!(text, "'?'");
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert_eq!(completed.observation.snapshot().unwrap().sources[0].complete_scope, typed);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
