//! Numeric object generations and exact local ticks establish agreement; display names never repair it.
use super::super::{
    CatalogContext, ObjectDefinitionFact, ObjectDefinitionRecord, OriginalProjection, SnapshotDataset, TelemetryRecord,
};
use crate::evidence::NativeProjection;
use culprit_mssql::synthesis::catalog_subjects::MssqlCatalogSubjects;

fn has(originals: &[(u16, &dyn OriginalProjection<NativeProjection>)], dataset: SnapshotDataset) -> bool {
    originals
        .iter()
        .any(|(_, original)| original.source().observation.snapshot().is_some_and(|header| header.dataset == dataset))
}

fn observe<'a>(subjects: &mut MssqlCatalogSubjects<'a>, record: &'a TelemetryRecord) -> bool {
    match record {
        TelemetryRecord::Operational(crate::Observation {
            body:
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlTable(table))),
            ..
        }) => subjects.observe_table(table),
        TelemetryRecord::Operational(crate::Observation {
            body:
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlIndex(index))),
            ..
        }) => subjects.observe_index(index),
        TelemetryRecord::Operational(crate::Observation {
            body:
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlStatistics(
                    statistic,
                ))),
            ..
        }) => subjects.observe_statistics(statistic),
        TelemetryRecord::ObjectDefinition(row) => observe_definition(subjects, &row.fact),
        _ => true,
    }
}

fn observe_definition<'a>(subjects: &mut MssqlCatalogSubjects<'a>, fact: &'a ObjectDefinitionFact) -> bool {
    match fact {
        ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlColumn(column))) => {
            subjects.observe_column(column)
        }
        ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlForeignKey(
            key,
        ))) => subjects.observe_foreign_key(key),
        ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlCheckConstraint(check),
        )) => subjects.observe_check_constraint(check),
        ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlDmlTrigger(
            trigger,
        ))) => subjects.observe_trigger(trigger),
        ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlObject(object))) => {
            subjects.observe_object(object)
        }
        ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlPartitionBoundary(boundary),
        )) => subjects.observe_partition_boundary(boundary),
        _ => true,
    }
}

fn columns_match(subjects: &MssqlCatalogSubjects<'_>, record: &TelemetryRecord) -> bool {
    match record {
        TelemetryRecord::Operational(crate::Observation {
            body:
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlIndex(index))),
            ..
        }) => subjects.columns_match_index(index),
        TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
            fact:
                ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlForeignKey(key))),
            ..
        }) => subjects.columns_match_foreign_key(key),
        TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
            fact:
                ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlCheckConstraint(check),
                )),
            ..
        }) => subjects.columns_match_check_constraint(check),
        _ => true,
    }
}

impl CatalogContext {
    pub(in crate::retained_synthesis::collected_evidence::catalogs) fn relational_subjects_are_coherent(
        originals: &[(u16, &dyn OriginalProjection<NativeProjection>)],
    ) -> bool {
        let mut subjects = MssqlCatalogSubjects::default();
        for (_, original) in originals {
            for row in original.records() {
                if !observe(&mut subjects, &row.row().record) {
                    return false;
                }
            }
        }
        let have_tables = has(originals, SnapshotDataset::Tables);
        let have_columns = has(originals, SnapshotDataset::Columns);
        subjects.tables_and_database_coherent(have_tables)
            && (!have_columns
                || originals.iter().all(|(_, original)| {
                    original.records().iter().all(|row| columns_match(&subjects, &row.row().record))
                }))
    }
}
