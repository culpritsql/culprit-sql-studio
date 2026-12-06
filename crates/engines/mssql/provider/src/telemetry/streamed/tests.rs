use culprit_core::telemetry::*;
mod connected_cache;
mod hyperscale_log_components;
mod native_catalog;
mod source_read;
use super::{fixture_stream::*, *};
use crate::{
    read::{ReadBatch, ReadResult},
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};

fn identity() -> Rec {
    Rec::of(&[
        ("database_name", Val::Text("sample".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}
fn request() -> CollectionRequest {
    CollectionRequest {
        subject: culprit_core::telemetry::CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::StatementGrants)),
        budget: CollectionBudget { page_rows: 1, max_snapshot_rows: 100_000, ..Default::default() },
    }
}
fn native_catalog_source<D: catalog::CatalogRecipe>(
    recipe: D,
    row: Rec,
    visible: bool,
    final_visible: bool,
    budget: CollectionBudget,
) -> native_catalog::BoundCatalog<D> {
    let metadata_at = |at, visible| replace(&clock(at), &[("metadata_visibility", Val::Int(i64::from(visible)))]);
    let native = FakeRead::new(vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![metadata_at("2020-01-01T06:02:00Z", visible)]),
        Ok(vec![pressure()]),
        Ok(vec![pressure()]),
        Ok(vec![identity()]),
        Ok(vec![metadata_at("2020-01-01T06:02:01Z", final_visible)]),
    ]);
    native_catalog::source(recipe, native, vec![batch(row, true)], budget)
}
type BoundLogical<R> = SnapshotSource<
    BoundPagedReader<LogicalReader<R>, culprit_core::facts::mssql::LogicalBinding<crate::SourceReadMetrics>>,
>;

fn logical_source<R: NativeStreamRead>(
    io: R,
    request: &CollectionRequest,
    host: String,
    port: u16,
    read: LogicalRead,
) -> Result<BoundLogical<R>> {
    logical_source_with_purpose(io, request, host, port, read, SnapshotPurpose::Dataset)
}
fn logical_source_with_purpose<R: NativeStreamRead>(
    io: R,
    request: &CollectionRequest,
    host: String,
    port: u16,
    read: LogicalRead,
    purpose: SnapshotPurpose,
) -> Result<BoundLogical<R>> {
    let (binding, focus) =
        culprit_core::facts::mssql::LogicalBinding::admit(request, read, culprit_core::facts::mssql::bind_reader_work)?;
    let native = LogicalReader::new(io, read, &request.budget, focus, host, port, purpose);
    binding.bind(native, request)
}
struct CatalogReplies {
    layout: Vec<ReadResult<Vec<Rec>>>,
    final_proof: Vec<ReadResult<Vec<Rec>>>,
}
fn logical_snapshot_with_native(
    recipe: LogicalRead,
    row: Rec,
    visible: bool,
    final_visible: bool,
    budget: CollectionBudget,
    native_reads: CatalogReplies,
) -> BoundLogical<StreamingRead> {
    let io = fixture_io(
        row,
        recipe == LogicalRead::HyperscaleLogComponents,
        (recipe == LogicalRead::QueryCompilation).then_some((visible, final_visible)),
        native_reads,
    );
    logical_source(
        io,
        &CollectionRequest {
            subject: culprit_core::telemetry::CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(recipe.dataset())),
            budget,
        },
        "fixture.invalid".into(),
        1433,
        recipe,
    )
    .unwrap()
}
use culprit_core::read_adapter::{BoundPagedReader, SnapshotSource};
fn fixture_io(
    row: Rec,
    cache_authority: bool,
    visibility: Option<(bool, bool)>,
    reads: CatalogReplies,
) -> StreamingRead {
    let CatalogReplies { layout, final_proof } = reads;
    let mut replies = if cache_authority {
        vec![
            Ok(vec![crate::grants::tests::platform()]),
            Ok(vec![crate::grants::tests::authority("2020-01-01T06:02:00Z")]),
        ]
    } else {
        vec![Ok(vec![Rec::of(&[("edition", Val::Int(5))])]), Ok(vec![identity()])]
    };
    if let Some((visible, _)) = visibility {
        replies.push(Ok(vec![replace(
            &clock("2020-01-01T06:02:00Z"),
            &[("metadata_visibility", Val::Int(i64::from(visible)))],
        )]));
    }
    replies.push(Ok(vec![pressure()]));
    replies.extend(layout);
    replies.push(Ok(vec![pressure()]));
    replies.extend(final_proof);
    if cache_authority {
        replies.push(Ok(vec![crate::grants::tests::authority("2020-01-01T06:02:01Z")]));
    } else {
        replies.push(Ok(vec![identity()]));
    }
    if let Some((_, final_visible)) = visibility {
        replies.push(Ok(vec![replace(
            &clock("2020-01-01T06:02:01Z"),
            &[("metadata_visibility", Val::Int(i64::from(final_visible)))],
        )]));
    }
    StreamingRead {
        native: FakeRead::new(replies),
        batches: vec![batch(row, true)].into(),
        starts: 0,
        pause_batches: false,
    }
}
#[tokio::test]
async fn index_recipe_uses_the_shared_stream_owner_and_final_coverage() {
    use crate::telemetry::index_operations::IndexOperations;
    let request = CollectionRequest {
        subject: culprit_core::telemetry::CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::IndexOperations)),
        budget: Default::default(),
    };
    let io = StreamingRead {
        native: FakeRead::new(vec![
            Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
            Ok(vec![identity()]),
            Ok(vec![clock("2020-01-01T06:02:00Z")]),
            Ok(vec![pressure()]),
            Ok(vec![crate::index_operations::tests::layout_row(true, &[])]),
            Ok(vec![pressure()]),
            Ok(vec![identity()]),
            Ok(vec![clock("2020-01-01T06:02:01Z")]),
        ]),
        batches: vec![batch(crate::index_operations::tests::row(), true)].into(),
        starts: 0,
        pause_batches: false,
    };
    let mut source = native_catalog::with_io(IndexOperations, io, &request);
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("page")
    };
    assert!(next_cursor.is_none());
    assert_eq!(source.reader().native().io.starts, 1);
    let TelemetryRecord::Operational(observation) = &records[0] else { panic!("operational") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlIndexOperations(index),
    )) = &observation.body
    else {
        panic!("index")
    };
    assert!(index.is_valid());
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
    use crate::telemetry::tables::Tables;
    for visible in [true, false] {
        let mut source =
            native_catalog_source(Tables, crate::tables::tests::row(), visible, visible, Default::default());
        if !visible {
            assert_eq!(source.describe().await.err().unwrap().code, culprit_core::ErrorCode::PermissionDenied);
            assert_eq!(source.reader().native().io.starts, 0);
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
            culprit_core::facts::MssqlFact::MssqlTable(table),
        )) = &observation.body
        else {
            panic!("table")
        };
        assert_eq!(table.estimated_rows.as_deref(), Some("9007199254740993"));
        assert_eq!(table.full_text.index.as_ref().unwrap().enabled, Some(false));
        assert_eq!(table.full_text.index.as_ref().unwrap().last_crawl_completed, Some(true));
        assert_eq!(observation.key, table.identity.key().unwrap());
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert_eq!(completed.observation.snapshot().unwrap().records, 1);
        assert_eq!(completed.observation.snapshot().unwrap().sources[0].source, crate::sources::TABLES.name);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn full_text_catalog_availability_survives_original_stream_sealing_without_an_extra_read() {
    use crate::telemetry::tables::Tables;
    for (native, expected) in [
        (0, MssqlCatalogAvailability::Available),
        (1, MssqlCatalogAvailability::Unsupported),
        (2, MssqlCatalogAvailability::PermissionDenied),
        (3, MssqlCatalogAvailability::Unknown),
    ] {
        let mut source = native_catalog_source(
            Tables,
            crate::tables::tests::without_full_text(native),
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
            culprit_core::facts::MssqlFact::MssqlTable(table),
        )) = observation.body
        else {
            panic!("table")
        };
        assert_eq!(table.full_text.availability, expected);
        assert!(table.full_text.index.is_none());
        assert_eq!(table.estimated_rows.as_deref(), Some("9007199254740993"));
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert_eq!(completed.observation.snapshot().unwrap().records, 1);
        assert_eq!(source.reader().native().io.starts, 1);
        assert_eq!(source.reader().native().io.native.calls.len(), 8);
        assert_eq!(source.query_count(), 8);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.reader().native().io.native.closed, 1);
    }
}

#[tokio::test]
async fn foreign_key_versions_require_complete_metadata_and_seal_the_definition_stream() {
    use crate::telemetry::foreign_keys::ForeignKeys;
    for visible in [true, false] {
        let mut source =
            native_catalog_source(ForeignKeys, crate::foreign_keys::tests::row(), visible, visible, Default::default());
        if !visible {
            assert_eq!(source.describe().await.err().unwrap().code, culprit_core::ErrorCode::PermissionDenied);
            assert_eq!(source.reader().native().io.starts, 0);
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
            assert_eq!(snapshot.sources[0].source, crate::sources::FOREIGN_KEYS.name);
            assert_eq!(source.reader().native().io.starts, 1);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn catalog_sql_bodies_obey_the_capture_budget_and_the_export_boundary_redacts_injected_text() {
    let roster = crate::native_roster();
    use crate::telemetry::columns::Columns;
    let budget = CollectionBudget { max_sql_bytes: 1024, ..Default::default() };
    let row =
        replace(&crate::columns::tests::row(), &[("default_bytes", Val::Int(2048)), ("default_value", Val::Null)]);
    let mut source = native_catalog_source(Columns, row, true, true, budget);
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
    else {
        panic!("definition page")
    };
    let TelemetryRecord::ObjectDefinition(record) = &records[0] else { panic!("definition") };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlColumn(column),
    )) = &record.fact
    else {
        panic!("column")
    };
    assert!(matches!(
        column.default.as_ref().unwrap().payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
    ));
    assert!(
        source
            .reader()
            .native()
            .io
            .native
            .calls
            .iter()
            .any(|call| call.sql.contains("DATALENGTH(dc.definition)<=1024"))
    );
    let mut fact = record.fact.clone();
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlColumn(column),
    )) = &mut fact
    else {
        unreachable!()
    };
    let raw = "(N'export-boundary-secret')";
    column.default = Some(CatalogExpression {
        native_sha256: Some(digest(raw.as_bytes())),
        payload: DefinitionPayload::Available {
            text: raw.into(),
            sha256: digest(raw.as_bytes()),
            redaction_version: REDACTION_VERSION,
        },
    });
    let record = ObjectDefinitionRecord::new(crate::sources::COLUMNS.name.into(), fact).unwrap();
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
    use crate::telemetry::statistics::Statistics;
    let row = replace(
        &crate::statistics::tests::row(),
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
    let mut source = native_catalog_source(Statistics, row, true, true, Default::default());
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("statistics page")
    };
    let TelemetryRecord::Operational(record) = &records[0] else { panic!("observation") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlStatistics(statistics),
    )) = &record.body
    else {
        panic!("statistics")
    };
    assert!(!statistics.properties_available);
    assert!(statistics.rows.is_none() && statistics.modifications.is_none());
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    let snapshot = completed.observation.snapshot().unwrap();
    assert_eq!(snapshot.records, 1);
    assert_eq!(snapshot.sources[0].state, culprit_core::SourceState::Partial);
    assert!(!snapshot.sources[0].complete_scope);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn index_capture_uses_native_column_identities_and_preserves_counter_availability() {
    let roster = crate::native_roster();
    use crate::telemetry::indexes::Indexes;
    let mut source = native_catalog_source(Indexes, crate::indexes::tests::row(), true, true, Default::default());
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("index page")
    };
    let TelemetryRecord::Operational(record) = &records[0] else { panic!("observation") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlIndex(index),
    )) = &record.body
    else {
        panic!("index")
    };
    assert_eq!(record.key, index.key().unwrap());
    assert_eq!(index.columns[0].name, "owner\u{1f}name");
    let MssqlIndexUsage::Observed(usage) = &index.usage else { panic!("usage") };
    assert_eq!(usage.user_seeks.as_deref(), Some("9007199254740993"));
    let exported = ExportedRecord::new_in(
        &initial,
        &CaptureIdentity { observation_id: "fixture".into(), revision: None },
        records[0].clone(),
        roster.require(&initial.target.engine()).unwrap(),
    )
    .unwrap();
    assert!(!serde_json::to_string(&exported).unwrap().contains("private-owner"));
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(completed.observation.snapshot().unwrap().sources[0].source, crate::sources::INDEXES.name);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn losing_metadata_visibility_prevents_a_drained_catalog_from_certifying_complete_scope() {
    use crate::telemetry::indexes::Indexes;
    let mut source = native_catalog_source(Indexes, crate::indexes::tests::row(), true, false, Default::default());
    let initial = source.describe().await.unwrap();
    source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    let snapshot = completed.observation.snapshot().unwrap();
    assert_eq!(snapshot.records, 1, "retain the facts that were read");
    assert_eq!(snapshot.sources[0].state, culprit_core::SourceState::Partial);
    assert_eq!(snapshot.sources[0].error_code, Some(culprit_core::ErrorCode::PermissionDenied));
    assert!(!snapshot.sources[0].complete_scope);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn check_definitions_keep_native_trust_and_body_availability_in_the_definition_stream() {
    use crate::telemetry::check_constraints::CheckConstraints;
    let mut source =
        native_catalog_source(CheckConstraints, crate::check_constraints::tests::row(), true, true, Default::default());
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
    else {
        panic!("definition page")
    };
    let TelemetryRecord::ObjectDefinition(definition) = &records[0] else { panic!("definition") };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlCheckConstraint(constraint),
    )) = &definition.fact
    else {
        panic!("check constraint")
    };
    assert!(constraint.disabled && !constraint.trusted);
    assert!(definition.is_valid());
    assert_eq!(definition.fact.definition_payloads().count(), 1);
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(completed.observation.snapshot().unwrap().sources[0].source, crate::sources::CHECK_CONSTRAINTS.name);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unknown_trigger_events_remain_definitions_with_partial_scope_after_the_stream_is_drained() {
    let roster = crate::native_roster();
    use crate::telemetry::triggers::Triggers;
    for known in [true, false] {
        let row = if known {
            crate::triggers::tests::row()
        } else {
            replace(&crate::triggers::tests::row(), &[("insert_event", Val::Null)])
        };
        let mut source = native_catalog_source(Triggers, row, true, true, Default::default());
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
            if known { culprit_core::SourceState::Collected } else { culprit_core::SourceState::Partial }
        );
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn object_metadata_uses_versioned_definitions_and_losing_visibility_keeps_scope_partial() {
    let roster = crate::native_roster();
    use crate::telemetry::objects::Objects;
    for final_visible in [true, false] {
        let mut source =
            native_catalog_source(Objects, crate::recorded::tests::row(), true, final_visible, Default::default());
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
        else {
            panic!("objects page")
        };
        assert!(next_cursor.is_none());
        let TelemetryRecord::ObjectDefinition(record) = &records[0] else { panic!("object definition") };
        let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlObject(object),
        )) = &record.fact
        else {
            panic!("native object")
        };
        assert_eq!(object.identity.created_without_offset, "2020-01-01T08:00:00.0030000");
        let mut changed = object.clone();
        changed.modified_without_offset = "2020-01-01T09:01:00.0070000".into();
        let second = ObjectDefinitionRecord::new(
            record.source.clone(),
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlObject(changed),
            )),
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
async fn partition_exports_keep_native_dates_after_redaction_and_qualify_missing_value_fingerprints() {
    let roster = crate::native_roster();
    use crate::telemetry::partitions::Partitions;
    for fingerprint in [true, false] {
        let row = if fingerprint {
            crate::partitions::tests::row()
        } else {
            replace(&crate::partitions::tests::row(), &[("native_value_sha256", Val::Null)])
        };
        let mut source = native_catalog_source(Partitions, row, true, true, Default::default());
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
        assert!(encoded.contains("2026-11-10T00:00:00.1234567"));
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert_eq!(completed.observation.snapshot().unwrap().sources[0].complete_scope, fingerprint);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
