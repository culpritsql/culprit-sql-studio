//! Project native relationships/options only after the original complete-scope and generation checks.
use super::super::{
    CatalogContext, CatalogProjection, CatalogSelection, ObjectDefinitionFact, OriginalProjection, Result,
    SnapshotDataset, StateSnapshotDescription, TelemetryRecord,
};
use crate::evidence::NativeProjection;
use crate::source_id;
use culprit_model::derived_diagnosis::DerivedContextIssue as Issue;
use culprit_mssql::synthesis::catalog_projection::{
    MssqlTableOption, PartitionProjection, TriggerProjection, constraints_source_outcome, project_partition_option,
    project_trigger_option,
};

#[derive(Default)]
pub(crate) struct Relations {
    pub(super) table_positions: std::collections::BTreeMap<(u32, u32), usize>,
    table_options: Vec<MssqlTableOption>,
}

impl CatalogProjection for Relations {
    fn qualify(&self, selection: &mut CatalogSelection<'_, TelemetryRecord>) {
        selection.require_complete_partitions(CatalogContext::partition_scope_is_complete);
        if !CatalogContext::relational_subjects_are_coherent(selection.originals()) {
            selection.withhold_changed_relations();
        }
    }

    fn project(
        &mut self,
        catalog: &mut CatalogContext,
        native: &StateSnapshotDescription,
        input: u16,
        original: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()> {
        let mut projected = true;
        for (position, row) in original.records().iter().enumerate() {
            projected &= catalog.project_mssql_record(native.dataset, &row.row().record, input, position, self);
        }
        catalog.coverage.record_native(native, input, projected)
    }

    fn finish(self: Box<Self>, catalog: &mut CatalogContext) {
        catalog.finish_relational_projection(*self);
    }
}

impl CatalogContext {
    pub(in crate::retained_synthesis::collected_evidence::catalogs) fn project_relation(
        &mut self,
        dataset: SnapshotDataset,
        fact: &ObjectDefinitionFact,
        input: u16,
        position: usize,
        relations: &mut Relations,
    ) -> bool {
        match (dataset, fact) {
            (
                SnapshotDataset::ForeignKeys,
                ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlForeignKey(key),
                )),
            ) => {
                if let Some(issue) = key.constraint_issue() {
                    self.provenance.record(
                        culprit_model::finding::CatalogObjectRef::Constraint {
                            schema: issue.schema.clone(),
                            table: issue.table.clone(),
                            name: issue.name.clone(),
                        },
                        input,
                        position,
                    );
                    self.constraints.push(issue);
                }
                let fk = key.as_ref().clone().into_foreign_key();
                self.provenance.record(
                    culprit_model::finding::CatalogObjectRef::ForeignKey {
                        schema: fk.schema.clone(),
                        table: fk.table.clone(),
                        name: fk.name.clone(),
                    },
                    input,
                    position,
                );
                self.foreign_keys.push(fk);
                true
            }
            (
                SnapshotDataset::CheckConstraints,
                ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlCheckConstraint(check),
                )),
            ) => {
                if let Some(issue) = check.constraint_issue() {
                    self.provenance.record(
                        culprit_model::finding::CatalogObjectRef::Constraint {
                            schema: issue.schema.clone(),
                            table: issue.table.clone(),
                            name: issue.name.clone(),
                        },
                        input,
                        position,
                    );
                    self.constraints.push(issue);
                }
                true
            }
            (
                SnapshotDataset::Triggers,
                ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlDmlTrigger(trigger),
                )),
            ) => match project_trigger_option(trigger) {
                TriggerProjection::PartialCatalog => {
                    self.coverage.issue(Issue::PartialCatalog);
                    false
                }
                TriggerProjection::Complete(option) => {
                    if let Some(option) = option {
                        relations.table_options.push(option);
                    }
                    true
                }
            },
            (
                SnapshotDataset::Partitions,
                ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlPartitionBoundary(boundary),
                )),
            ) => match project_partition_option(boundary) {
                PartitionProjection::Skip => true,
                PartitionProjection::PartialCatalog => {
                    self.coverage.issue(Issue::PartialCatalog);
                    false
                }
                PartitionProjection::Invalid => false,
                PartitionProjection::Option(option) => {
                    relations.table_options.push(option);
                    true
                }
            },
            // This metadata supplies exact subject kind/generation for the shared coherence guard only.
            // It supplies neither SQL module definitions nor a UTC create/alter event.
            (
                SnapshotDataset::Objects,
                ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlObject(_))),
            ) => true,
            _ => false,
        }
    }
    pub(in crate::retained_synthesis::collected_evidence::catalogs) fn finish_relational_projection(
        &mut self,
        relations: Relations,
    ) {
        for option in relations.table_options {
            if let Some(index) = relations.table_positions.get(&(option.parent.database_id, option.parent.object_id)) {
                self.tables[*index]
                    .storage
                    .get_or_insert_with(crate::TableStorage::default)
                    .options
                    .push(option.option);
            } else {
                self.coverage.issue(Issue::PartialCatalog);
            }
        }
        let assessed = self.has_constraint_inputs();
        if self.coverage.has_native(culprit_model::coverage::sources::FOREIGN_KEYS)
            || self.coverage.has_native(source_id::CHECK_CONSTRAINTS)
        {
            self.coverage.record_combined_native(constraints_source_outcome(assessed, self.constraints.is_empty()));
        }
    }
}
