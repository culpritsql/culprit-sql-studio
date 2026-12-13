//! Bind admitted native records to the registered catalog interpreter. Only this
//! layer sees both the concrete record union and the original receipt positions.
use super::{
    CatalogContext, CatalogProjection, ConstraintIssue, ObjectDefinitionFact, ObjectDefinitionRecord,
    OriginalProjection, Result, SnapshotDataset, StateSnapshotDescription, TelemetryRecord,
};
use crate::{evidence::NativeProjection, source_id};
use culprit_model::catalog::{NativeCatalogCounters, NativeCatalogDefinition};
use culprit_model::native_counters::NativeCounterSet;
use culprit_model::{SourceId, derived_diagnosis::DerivedContextIssue as Issue};
use culprit_mysql_knowledge::catalog::{TableEngines, archive};
use culprit_postgres_knowledge::{
    catalog_scan::{
        archive::{Archive as PostgresCatalog, sequences, tables},
        project_check_constraint as postgres_check,
    },
    family::retained_catalog::{self, Relations},
};
use culprit_protocol::ProjectedCatalog;
use culprit_yugabyte_knowledge::catalog_scan::{
    archive::Archive as YugabyteCatalog, project_check_constraint as yugabyte_check,
};
use std::collections::BTreeMap;

fn counter_sets(
    original: &dyn OriginalProjection<NativeProjection>,
) -> impl Iterator<Item = Option<&NativeCounterSet>> {
    original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::Operational(crate::Observation {
            body: crate::ObservationBody::CounterSet(native), ..
        }) => Some(native.as_ref()),
        _ => None,
    })
}

fn catalog_points(
    original: &dyn OriginalProjection<NativeProjection>,
) -> impl Iterator<Item = Option<&NativeCatalogCounters>> {
    original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::Operational(crate::Observation {
            body: crate::ObservationBody::CatalogCounters(native),
            ..
        }) => Some(native.as_ref()),
        _ => None,
    })
}

fn catalog_definitions(
    original: &dyn OriginalProjection<NativeProjection>,
) -> impl Iterator<Item = Option<&NativeCatalogDefinition>> {
    original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
            fact: ObjectDefinitionFact::NativeCatalog(native),
            ..
        }) => Some(native.as_ref()),
        _ => None,
    })
}

impl CatalogProjection for TableEngines {
    fn project(
        &mut self,
        catalog: &mut CatalogContext,
        native: &StateSnapshotDescription,
        input: u16,
        original: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()> {
        let Some(database) = original.source().target.database() else {
            catalog.coverage.issue(Issue::PartialCatalog);
            return Ok(());
        };
        let database = database.database.as_str();
        let projected = match native.dataset {
            SnapshotDataset::Tables => self.project_tables(database, catalog_points(original)),
            SnapshotDataset::Indexes => {
                self.project_indexes(database, catalog_points(original).map(|row| row.map(|native| &native.catalog)))
            }
            SnapshotDataset::Columns => archive::columns(database, catalog_definitions(original)),
            SnapshotDataset::ForeignKeys => archive::foreign_keys(database, catalog_definitions(original)),
            SnapshotDataset::CheckConstraints => archive::checks(database, catalog_definitions(original)),
            SnapshotDataset::Sequences => archive::sequences(database, catalog_points(original)),
            _ => ProjectedCatalog { rows: Vec::new(), complete: false },
        };
        catalog.bind_projection(native.dataset, input, projected);
        Ok(())
    }
}

fn relation_definitions(
    relations: &mut Relations,
    dataset: SnapshotDataset,
    original: &dyn OriginalProjection<NativeProjection>,
    check: fn(&BTreeMap<String, String>) -> Option<ConstraintIssue>,
) -> ProjectedCatalog {
    let rows = catalog_definitions(original);
    match dataset {
        SnapshotDataset::Columns => relations.columns(rows),
        SnapshotDataset::ForeignKeys => retained_catalog::foreign_keys(rows),
        SnapshotDataset::CheckConstraints => retained_catalog::checks(rows, check),
        _ => ProjectedCatalog { rows: Vec::new(), complete: false },
    }
}

impl CatalogProjection for PostgresCatalog {
    fn project(
        &mut self,
        catalog: &mut CatalogContext,
        native: &StateSnapshotDescription,
        input: u16,
        original: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()> {
        let projected = match native.dataset {
            SnapshotDataset::Tables => tables(counter_sets(original)),
            SnapshotDataset::Indexes => self.indexes(catalog_points(original)),
            SnapshotDataset::Sequences => sequences(catalog_points(original)),
            dataset => relation_definitions(&mut self.relations, dataset, original, postgres_check),
        };
        catalog.bind_projection(native.dataset, input, projected);
        Ok(())
    }

    fn finish(self: Box<Self>, catalog: &mut CatalogContext) {
        catalog.finish_constraint_coverage();
    }
}

impl CatalogProjection for YugabyteCatalog {
    fn project(
        &mut self,
        catalog: &mut CatalogContext,
        native: &StateSnapshotDescription,
        input: u16,
        original: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()> {
        let projected = match native.dataset {
            SnapshotDataset::Tables => YugabyteCatalog::tables(catalog_points(original)),
            SnapshotDataset::Indexes => self.indexes(catalog_points(original)),
            dataset => relation_definitions(&mut self.relations, dataset, original, yugabyte_check),
        };
        catalog.bind_projection(native.dataset, input, projected);
        Ok(())
    }

    fn finish(self: Box<Self>, catalog: &mut CatalogContext) {
        catalog.finish_constraint_coverage();
    }
}

impl CatalogContext {
    fn bind_projection(&mut self, ds: SnapshotDataset, index: u16, projected: ProjectedCatalog) {
        let source = match ds {
            SnapshotDataset::Tables => Some(culprit_model::coverage::sources::TABLES),
            SnapshotDataset::Indexes => Some(culprit_model::coverage::sources::INDEXES),
            SnapshotDataset::Columns => Some(culprit_model::coverage::sources::COLUMNS),
            SnapshotDataset::ForeignKeys => Some(culprit_model::coverage::sources::FOREIGN_KEYS),
            SnapshotDataset::CheckConstraints => Some(source_id::CHECK_CONSTRAINTS),
            SnapshotDataset::Sequences => Some(source_id::SEQUENCE_CAPACITY),
            _ => None,
        };
        self.coverage.record_declared(ds, index, source.map(SourceId::from_static), &projected);
        self.append_catalog(index, projected);
    }

    fn finish_constraint_coverage(&mut self) {
        if self.has_constraint_inputs() {
            self.coverage
                .record_combined(SourceId::from_static(crate::source_id::CONSTRAINTS), self.constraints.is_empty());
        }
    }
}
