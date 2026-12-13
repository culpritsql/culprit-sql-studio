use super::*;
use crate::{catalog::Kind, digest_history::DigestDefinition};
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeIdentity, NativeQueryIdentity,
    catalog::NativeCatalogDefinition,
    plan::{DefinitionPayload, PayloadUnavailable},
};

fn header(kind: MysqlSnapshotKind) -> MysqlPagedHeader {
    let read = PagedRead::new(kind, &CollectionBudget::default());
    MysqlPagedHeader {
        kind: read.kind,
        database: DatabaseIdentity::server(crate::ID, "shop", "fixture.invalid", 3306, None),
        observed_from: "2026-01-02T03:04:05Z".into(),
        recipes: read.declared,
        execution: None,
        settings: None,
    }
}

fn measured(kind: Kind, database: &str) -> MysqlSnapshotRow {
    let catalog = NativeCatalogDefinition {
        identity: NativeIdentity::new("orders").qualified("schema", database),
        object_type: kind.object_type().into(),
        properties: Default::default(),
        definition: None,
        predicate: None,
    };
    MysqlSnapshotRow::Catalog(kind, catalog.measured(MeasurementScope::Database, vec![]))
}

#[test]
fn shared_metadata_view_cannot_substitute_sequences_for_tables_or_a_different_schema() {
    let tables = header(MysqlSnapshotKind::Catalog(Kind::Tables));
    let source = Kind::Tables.source();
    assert_eq!(source, Kind::Sequences.source());
    assert!(tables.accepts(source, &measured(Kind::Tables, "shop")));
    assert!(!tables.accepts(source, &measured(Kind::Sequences, "shop")));
    assert!(!tables.accepts(source, &measured(Kind::Tables, "archive")));
    assert!(!tables.accepts(Kind::Columns.source(), &measured(Kind::Tables, "shop")));
    let read = PagedRead::new(tables.kind, &CollectionBudget::default());
    assert!(read.require_selected(Recipe::Catalog(Kind::Tables)).is_ok());
    assert!(read.require_selected(Recipe::Catalog(Kind::Sequences)).is_err());
}

#[test]
fn one_statistics_selection_admits_exactly_the_index_and_histogram_sources() {
    let statistics = header(MysqlSnapshotKind::Catalog(Kind::Statistics));
    let kinds = [Kind::Statistics, Kind::Histograms];
    assert_eq!(statistics.sources().collect::<Vec<_>>(), kinds.map(Kind::source));
    for kind in kinds {
        assert!(statistics.accepts(kind.source(), &measured(kind, "shop")));
    }
    assert_eq!(Kind::Statistics.source(), Kind::Indexes.source());
    assert!(!statistics.accepts(Kind::Statistics.source(), &measured(Kind::Indexes, "shop")));
}

#[test]
fn digest_rows_must_belong_to_the_selected_database_and_native_question() {
    let definition = |schema: &str| {
        MysqlSnapshotRow::StatementDefinition(DigestDefinition {
            identity: NativeQueryIdentity {
                query_id: "0123456789abcdef0123456789abcdef".into(),
                qualifiers: [("schema".into(), schema.into())].into(),
            },
            sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
            source_text_bytes: None,
        })
    };
    let selected = header(MysqlSnapshotKind::StatementDefinitions);
    let counters = header(MysqlSnapshotKind::StatementCounters);
    assert_eq!(counters.partition(), culprit_protocol::SourcePartition::Target);
    assert!(matches!(counters.kind(), MysqlSnapshotKind::StatementCounters));
    let source = native::statements::SOURCE;
    assert!(selected.accepts(source, &definition("shop")));
    assert!(!selected.accepts(source, &definition("archive")));
    assert!(!counters.accepts(source, &definition("shop")));
}
