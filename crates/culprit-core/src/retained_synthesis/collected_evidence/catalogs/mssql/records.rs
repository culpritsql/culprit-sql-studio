use super::super::{
    CatalogContext, ObjectDefinitionFact, ObjectDefinitionRecord, SnapshotDataset, TelemetryRecord, relational,
};
use culprit_mssql::synthesis::catalog_projection::{project_column_info, project_index_presentation};
use culprit_mssql_portable::reports::catalog::MssqlIndexParentKind;
impl CatalogContext {
    pub(in crate::retained_synthesis::collected_evidence::catalogs) fn project_mssql_record(
        &mut self,
        dataset: SnapshotDataset,
        record: &TelemetryRecord,
        input: u16,
        position: usize,
        relations: &mut relational::Relations,
    ) -> bool {
        match (dataset, record) {
            (
                SnapshotDataset::Tables,
                TelemetryRecord::Operational(crate::Observation {
                    body:
                        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                            crate::facts::MssqlFact::MssqlTable(table),
                        )),
                    ..
                }),
            ) => {
                if let Some(projected_table) = crate::TableStat::from_mssql_catalog(table.as_ref().clone()) {
                    crate::retained_synthesis::collected_evidence::record_provenance(
                        &mut self.provenance,
                        culprit_model::finding::CatalogObjectRef::Table {
                            schema: projected_table.schema.clone(),
                            table: projected_table.name.clone(),
                        },
                        input,
                        position,
                    );
                    relations
                        .table_positions
                        .insert((table.identity.database_id, table.identity.object_id), self.tables.len());
                    self.tables.push(projected_table);
                } else {
                    return false;
                }
            }
            (
                SnapshotDataset::Indexes,
                TelemetryRecord::Operational(crate::Observation {
                    body:
                        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                            crate::facts::MssqlFact::MssqlIndex(index),
                        )),
                    ..
                }),
            ) => {
                if index.parent_kind == MssqlIndexParentKind::IndexedView {
                    return true;
                }
                let Some(presentation) = project_index_presentation(index) else {
                    return false;
                };
                if let Some(projected_index) =
                    crate::IndexStat::from_mssql_catalog(index.as_ref().clone(), presentation)
                {
                    crate::retained_synthesis::collected_evidence::record_provenance(
                        &mut self.provenance,
                        culprit_model::finding::CatalogObjectRef::Index {
                            schema: projected_index.schema.clone(),
                            table: projected_index.table.clone(),
                            index: projected_index.name.clone(),
                        },
                        input,
                        position,
                    );
                    self.indexes.push(projected_index);
                } else {
                    return false;
                }
            }
            (
                SnapshotDataset::Columns,
                TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                    fact:
                        ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlColumn(
                            column,
                        ))),
                    ..
                }),
            ) => {
                let Some(projected_col) = project_column_info(column) else {
                    return false;
                };
                crate::retained_synthesis::collected_evidence::record_provenance(
                    &mut self.provenance,
                    culprit_model::finding::CatalogObjectRef::Column {
                        schema: projected_col.schema.clone(),
                        table: projected_col.table.clone(),
                        column: projected_col.name.clone(),
                    },
                    input,
                    position,
                );
                self.columns.push(projected_col);
            }
            (
                SnapshotDataset::Statistics,
                TelemetryRecord::Operational(crate::Observation {
                    body:
                        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                            crate::facts::MssqlFact::MssqlStatistics(statistic),
                        )),
                    ..
                }),
            ) => {
                let projected_stat = statistic.as_ref().clone().into_statistics_info(None);
                crate::retained_synthesis::collected_evidence::record_provenance(
                    &mut self.provenance,
                    culprit_model::finding::CatalogObjectRef::Statistics {
                        schema: projected_stat.schema.clone(),
                        table: projected_stat.table.clone(),
                        name: projected_stat.name.clone(),
                    },
                    input,
                    position,
                );
                self.statistics.push(projected_stat);
            }
            (dataset, TelemetryRecord::ObjectDefinition(row)) => {
                return self.project_relation(dataset, &row.fact, input, position, relations);
            }
            _ => return false,
        }
        true
    }
}
