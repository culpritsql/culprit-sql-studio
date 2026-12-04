use crate::{
    WindowSchemaCatalog,
    facts::{EngineFact, MssqlFact},
    telemetry::{
        CatalogExpression, DefinitionPayload, MssqlDataset, MssqlIndexParentKind, MssqlIndexPresentation,
        ObjectDefinitionFact, SnapshotDataset, TelemetryRecord,
    },
};
use culprit_protocol::OperationalWindowRead;

pub(super) fn operational_read(dataset: SnapshotDataset) -> Option<OperationalWindowRead> {
    match dataset {
        SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory) => Some(OperationalWindowRead::RequestGrants),
        SnapshotDataset::Mssql(MssqlDataset::CachedRuntime) => Some(OperationalWindowRead::CompletedSpills),
        _ => None,
    }
}

pub(super) fn spill_definitions(dataset: SnapshotDataset) -> bool {
    matches!(dataset, SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions) | SnapshotDataset::RetainedPlans)
}

pub(super) fn append_schema(catalog: &mut WindowSchemaCatalog, dataset: SnapshotDataset, record: &TelemetryRecord) {
    let fact = match record {
        TelemetryRecord::Operational(row) => row.body.engine_fact(),
        TelemetryRecord::ObjectDefinition(row) => match &row.fact {
            ObjectDefinitionFact::Engine(fact) => Some(fact),
            _ => None,
        },
        _ => None,
    };
    if let Some(EngineFact::Mssql(fact)) = fact {
        project_schema(catalog, dataset, fact);
    }
}

fn project_schema(catalog: &mut WindowSchemaCatalog, dataset: SnapshotDataset, fact: &MssqlFact) {
    match (dataset, fact) {
        (SnapshotDataset::Tables, MssqlFact::MssqlTable(table)) => {
            if let Some(stat) = table.as_ref().clone().into_table_stat() {
                catalog.tables.push(stat);
            }
        }
        (SnapshotDataset::Indexes, MssqlFact::MssqlIndex(index))
            if index.parent_kind != MssqlIndexParentKind::IndexedView =>
        {
            let presentation = MssqlIndexPresentation {
                filter: expression_text(index.filter.as_ref()),
                filter_facts: None,
                last_read: None,
            };
            if let Some(stat) = index.as_ref().clone().into_index_stat(presentation) {
                catalog.indexes.push(stat);
            }
        }
        (SnapshotDataset::Columns, MssqlFact::MssqlColumn(column)) => {
            catalog.columns.push(column.as_ref().clone().into_column_info(expression_text(column.default.as_ref())))
        }
        (SnapshotDataset::ForeignKeys, MssqlFact::MssqlForeignKey(foreign_key)) => {
            catalog.foreign_keys.push(foreign_key.as_ref().clone().into_foreign_key())
        }
        _ => {}
    }
}
fn expression_text(expression: Option<&CatalogExpression>) -> Option<String> {
    match &expression?.payload {
        DefinitionPayload::Available { text, .. } => Some(text.clone()),
        _ => None,
    }
}
