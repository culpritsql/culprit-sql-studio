use super::Fixture;
use culprit_core::{
    retained_synthesis::collected_evidence::{analyze_catalog_originals_in, catalogs::CatalogContext},
    telemetry::*,
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{derived_diagnosis::DerivedContextIssue, finding::CatalogObjectRef};
use culprit_model::{
    derived_diagnosis::{DerivedCatalogTime, DerivedDisplayContext, DerivedInputRole},
    error_detail::CollectionStop,
    time::canonical_time,
};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream, derived_diagnosis::DerivedFindingScope,
};
use culprit_workspace::registry;
use std::sync::Arc;

#[tokio::test]
async fn selected_file_catalog_reopens_with_only_observed_structure() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("catalog.sqlite");
    let writer = rusqlite::Connection::open(&path).unwrap();
    writer
        .execute_batch(
            "CREATE TABLE parent (id TEXT PRIMARY KEY) WITHOUT ROWID;
             CREATE TABLE items (id INTEGER PRIMARY KEY, explicit_ref TEXT, implicit_ref TEXT,
                 label TEXT DEFAULT 'private-default',
                 FOREIGN KEY (explicit_ref) REFERENCES parent(id) ON DELETE CASCADE,
                 FOREIGN KEY (implicit_ref) REFERENCES parent);
             CREATE INDEX ix_label ON items(label COLLATE NOCASE DESC);
             CREATE INDEX ix_partial ON items(label) WHERE label = 'private-predicate';
             CREATE INDEX ix_expression ON items(lower(label || 'private-expression'));",
        )
        .unwrap();
    drop(writer);

    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
    let provider = registry::provider(&culprit_protocol::connection::ConnectionSpec {
        engine: Some(owner.id()),
        database: Some(path.to_string_lossy().into()),
        ..Default::default()
    })
    .unwrap();
    let scan = provider
        .acquire("fixture", &culprit_model::snapshot_options::SnapshotOptions::default())
        .await
        .unwrap()
        .compose(owner, &roster)
        .unwrap();
    let kinds =
        [SnapshotDataset::Tables, SnapshotDataset::Columns, SnapshotDataset::ForeignKeys, SnapshotDataset::Indexes];
    let mut originals = Vec::new();
    for (index, kind) in kinds.into_iter().enumerate() {
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(kind),
            budget: CollectionBudget::default(),
        };
        let mut source = provider
            .telemetry()
            .unwrap()
            .telemetry_source(culprit_workspace::TelemetryRequest::Ordinary(&request))
            .unwrap();
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor: None } = source.read_page(kind.stream(), None).await.unwrap()
        else {
            panic!("small catalog capture should fit on one page");
        };
        assert_eq!(initial.target.database(), scan.identity.as_ref());
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        let wire = serde_json::to_string(&records).unwrap();
        for secret in ["private-default", "private-predicate", "private-expression"] {
            assert!(!wire.contains(secret));
        }
        let bounds = completed.observation.snapshot().unwrap();
        let fixture = Fixture::with_collector_bounds_and_sequence(
            completed.clone(),
            records,
            100_000 + index as u64,
            &bounds.observed_from,
            &bounds.observed_until,
        )
        .await
        .unwrap();
        let family = if kind == SnapshotDataset::Tables || kind == SnapshotDataset::Indexes {
            EvidenceFamily::OperationalSamples
        } else {
            EvidenceFamily::ObjectDefinitions
        };
        originals.push(fixture.read_families(&[family]).await);
    }
    // Replay has no file reader and must work after the original file is gone.
    std::fs::remove_file(path).unwrap();
    let verified = originals.iter().map(|capture| capture.verified_original().unwrap()).collect::<Vec<_>>();
    let primary = &verified[3];
    let companions: [&culprit_core::evidence::NativeProjection<'_>; 4] =
        [primary, &verified[0], &verified[1], &verified[2]];
    let projected = CatalogContext::from_catalog_primary_in(primary, &companions, &roster).unwrap();
    assert!(projected.issues().contains(&DerivedContextIssue::PartialCatalog));
    assert_eq!(projected.inputs(), [0, 1, 2, 3]);
    assert!(projected.projected_datasets().contains(&SnapshotDataset::Tables));
    assert!(projected.projected_datasets().contains(&SnapshotDataset::Columns));
    assert!(!projected.projected_datasets().contains(&SnapshotDataset::Indexes));
    assert!(!projected.projected_datasets().contains(&SnapshotDataset::ForeignKeys));

    let report = analyze_catalog_originals_in(
        primary,
        &companions,
        &culprit_core::analysis::Pipeline::builtin(),
        &roster,
        owner,
    )
    .unwrap();
    assert_eq!(report.companion_inputs, [1, 2, 3]);
    let snapshot = &report.report.snapshot;
    assert_eq!(snapshot.tables.len(), 2);
    assert!(snapshot.tables.iter().all(|row| row.has_primary_key && row.definition.is_none() && row.rows.is_none()));
    let label = snapshot.columns.iter().find(|row| row.table == "items" && row.name == "label").unwrap();
    assert!(label.default.is_none());
    let index = snapshot.indexes.iter().find(|row| row.name == "ix_label").unwrap();
    assert_eq!(index.columns, ["label DESC"]);
    assert_eq!(index.opclasses.as_deref().unwrap(), ["COLLATE NOCASE"]);
    assert!(index.definition.is_none() && index.has_statistics.is_none());
    assert!(snapshot.indexes.iter().any(|row| row.is_primary_key && row.is_clustered));
    assert!(!snapshot.indexes.iter().any(|row| matches!(row.name.as_str(), "ix_partial" | "ix_expression")));
    assert_eq!(snapshot.foreign_keys.len(), 1);
    let key = &snapshot.foreign_keys[0];
    assert_eq!(key.columns, ["explicit_ref"]);
    assert_eq!(key.ref_columns, ["id"]);
    assert_eq!(key.delete_rule.as_deref(), Some("CASCADE"));
    let object =
        CatalogObjectRef::ForeignKey { schema: key.schema.clone(), table: key.table.clone(), name: key.name.clone() };
    let (provenance, None) = report.provenance.references(&companions, &[object]).unwrap().finish() else { panic!() };
    let [receipt] = provenance.as_slice() else { panic!("one explicit foreign key row") };
    assert!(receipt.belongs_to(companions[3].original()));
    assert_eq!(receipt.stream, TelemetryStream::ObjectDefinitions);
    assert_eq!(receipt, &companions[3].reference(receipt.row_ordinal as usize).unwrap());
}

#[tokio::test]
async fn selected_catalog_details_keep_exact_values_after_the_file_is_gone() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("details.sqlite");
    let writer = rusqlite::Connection::open(&path).unwrap();
    writer
        .execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT DEFAULT 'private-default');
         CREATE INDEX ix_label ON items(label);
         CREATE TRIGGER items_update AFTER UPDATE ON items BEGIN SELECT 'private-body'; END;
         INSERT INTO items VALUES (9007199254740993, 'a');
         ANALYZE;",
        )
        .unwrap();
    drop(writer);

    let roster =
        Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap());
    let provider = registry::provider(&culprit_protocol::connection::ConnectionSpec {
        engine: Some(culprit_portable_roster::engine_ids::SQLITE),
        database: Some(path.to_string_lossy().into()),
        ..Default::default()
    })
    .unwrap();

    let mut archives = Vec::new();
    for kind in
        [SnapshotDataset::Objects, SnapshotDataset::Triggers, SnapshotDataset::Statistics, SnapshotDataset::Sequences]
    {
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(kind),
            budget: CollectionBudget::default(),
        };
        let mut source = provider
            .telemetry()
            .unwrap()
            .telemetry_source(culprit_workspace::TelemetryRequest::Ordinary(&request))
            .unwrap();
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor: None } = source.read_page(kind.stream(), None).await.unwrap()
        else {
            panic!("catalog point must fit on one page")
        };
        let native = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        let family = if matches!(kind, SnapshotDataset::Objects | SnapshotDataset::Triggers) {
            EvidenceFamily::ObjectDefinitions
        } else {
            EvidenceFamily::OperationalSamples
        };
        #[cfg(feature = "collector")]
        let local = culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture::snapshot(
            native.clone(),
            records.clone(),
        )
        .await;
        let header = native.observation.snapshot().unwrap();
        let fixture =
            Fixture::with_collector_bounds(native.clone(), records, &header.observed_from, &header.observed_until)
                .await
                .unwrap();
        let capture = fixture.read_families(&[family]).await;
        #[cfg(feature = "collector")]
        assert_local_catalog_matches_archive(kind, &local, &capture, &roster).await;
        archives.push((kind, capture, fixture));
    }
    std::fs::remove_file(path).unwrap();

    for (kind, archive, fixture) in archives {
        let section = culprit_workspace::collected_resources::catalog_section_in(&archive, &roster).unwrap();
        assert_eq!(section.header.status, culprit_model::SectionStatus::Collected);
        assert!(section.header.observed_rows.unwrap() > 0);
        let wire = serde_json::to_string(&culprit_model::presentation::section::public_generic(&section)).unwrap();
        for secret in ["private-body", "private-default", "details.sqlite", "CREATE TRIGGER"] {
            assert!(!wire.contains(secret), "{wire}");
        }
        let entry = |name| section.body.entries.iter().find(|row| row.title.text() == name).unwrap();
        match kind {
            SnapshotDataset::Objects => {
                let trigger = entry("items_update");
                assert!(trigger.values.iter().any(|value| value.key == "relation"));
                assert!(!trigger.values.iter().any(|value| value.key == "root-page"));
                entry("ix_label");
            }
            SnapshotDataset::Triggers => assert_eq!(entry("items_update").values.len(), 1),
            SnapshotDataset::Statistics => assert!(wire.contains("row-estimate") && wire.contains("ix_label")),
            SnapshotDataset::Sequences => {
                assert_eq!(
                    entry("items").values[0].cell,
                    culprit_model::SectionCell::Counter { value: culprit_model::Counter::new(9_007_199_254_740_993) },
                );
                assert_sequence_replay(&archive, roster.clone());
                fixture.remove_first_row(TelemetryStream::OperationalSamples);
                let read = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
                let missing = culprit_workspace::collected_resources::catalog_section_in(&read, &roster).unwrap();
                assert_eq!(missing.header.status, culprit_model::SectionStatus::Partial);
                assert!(missing.body.entries.is_empty());
            }
            _ => unreachable!(),
        }
    }
}

fn assert_sequence_replay(archive: &culprit_core::evidence::EvidenceCapture, roster: Arc<culprit_model::Roster>) {
    let analyzer = culprit_workspace::ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "sequence-catalog-test",
        roster,
    )
    .unwrap();
    let display = DerivedDisplayContext { connection_alias: "Items".into(), environment: None, database_name: None };
    let diagnosis = analyzer.synthesize_captures(archive, &[], archive.collected_until(), &display).unwrap();
    let [input] = diagnosis.description.inputs.as_slice() else { panic!("expected the original sequence capture") };
    assert_eq!(input.capture, *archive.verified_original().unwrap().original());
    assert_eq!(input.role, DerivedInputRole::Catalog);
    let at = canonical_time(&archive.source().observation.snapshot().unwrap().observed_until).unwrap();
    assert_eq!(input.catalog.as_ref().unwrap().native_time, Some(DerivedCatalogTime::Utc { at }));
    let evaluations = &diagnosis.description.finding_evaluations;
    assert!(
        evaluations
            .assessments
            .iter()
            .any(|assessment| assessment.input == 0 && matches!(assessment.scope, DerivedFindingScope::Catalog))
    );
}

#[cfg(feature = "collector")]
async fn assert_local_catalog_matches_archive(
    kind: SnapshotDataset,
    fixture: &culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture,
    archive: &culprit_core::evidence::EvidenceCapture,
    roster: &culprit_model::Roster,
) {
    use culprit_model::limits::OperationGuard;
    use culprit_native_collector::collector::{
        analytical::test_support::FIXTURE_ROUTE_GENERATION, outbox::CompletedCaptureBudget,
    };
    use culprit_workspace::{
        LocalCaptureAnalysisKind, LocalCaptureReader, LocalCaptureRequest, LocalCaptureRoute, LocalCapturedAnalysis,
        OutboxCaptureReader,
    };
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
        ),
    )
    .unwrap();
    let analysis = if matches!(kind, SnapshotDataset::Objects | SnapshotDataset::Triggers) {
        LocalCaptureAnalysisKind::CatalogObjects
    } else {
        LocalCaptureAnalysisKind::CatalogMeasurements
    };
    let request = |operation| LocalCaptureRequest {
        connection: "local-evidence",
        route: Some(LocalCaptureRoute { id: "local-evidence", generation: FIXTURE_ROUTE_GENERATION }),
        observation_id: &fixture.manifest.capture.observation_id,
        analysis,
        operation,
    };
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let output = reader.analyze(request(guard.handle())).await.unwrap();
    assert_eq!(output.kind(), analysis);
    let LocalCapturedAnalysis::Catalog(local) = output else { panic!("catalog section") };
    assert_eq!(local.original().capture, fixture.manifest.capture);
    assert_eq!(local.collected_from(), fixture.manifest.started_at);
    assert_eq!(Some(local.collected_until()), fixture.manifest.finished_at.as_deref());
    assert_eq!(local.section(), &culprit_workspace::collected_resources::catalog_section_in(archive, roster).unwrap());

    let operation = guard.handle();
    drop(guard);
    let stopped = reader.analyze(request(operation)).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&stopped), CollectionStop::Cancelled);
}
