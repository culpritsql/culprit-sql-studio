use super::Fixture;
use culprit_core::{
    CatalogObjectRef, DerivedContextIssue, Provider, TelemetryProvider,
    retained_synthesis::collected_evidence::{analyze_catalog_originals_in, catalogs::CatalogContext},
    telemetry::*,
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_sqlite_provider::SqliteProvider;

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

    let roster = culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::SQLITE]).unwrap();
    let owner = roster.require(&culprit_core::engine_ids::SQLITE).unwrap();
    let provider = SqliteProvider::new(&culprit_core::ConnectionSpec {
        engine: Some(owner.id()),
        database: Some(path.to_string_lossy().into()),
        ..Default::default()
    })
    .unwrap();
    let scan = provider
        .acquire("fixture", &culprit_core::SnapshotOptions::default())
        .await
        .unwrap()
        .compose(owner, &roster)
        .unwrap()
        .into_draft()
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
        let mut source = provider.telemetry_source(&request).unwrap();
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
    let companions: [&dyn culprit_evidence::original_projection::OriginalProjection<culprit_core::evidence::NativeProjection>;
        4] = [primary, &verified[0], &verified[1], &verified[2]];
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
    let provenance = &report.provenance[&CatalogObjectRef::ForeignKey {
        schema: key.schema.clone(),
        table: key.table.clone(),
        name: key.name.clone(),
    }];
    assert_eq!(provenance.len(), 1);
    assert_eq!(provenance[0].0, 3);
}
