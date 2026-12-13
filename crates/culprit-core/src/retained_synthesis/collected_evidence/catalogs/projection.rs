use super::{
    CatalogContext, ObjectDefinitionFact, ObjectDefinitionRecord, OriginalProjection, Result, SnapshotDataset,
    StateSnapshotDescription, TelemetryRecord, relational, settings,
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::invalid;
use culprit_model::{EngineId, derived_diagnosis::DerivedContextIssue as Issue, locate_error};

/// Native joins are scoped to one admitted catalog selection. The completed
/// catalog only retains the material used by checks and its original provenance.
pub trait CatalogProjection {
    fn project(
        &mut self,
        catalog: &mut CatalogContext,
        native: &StateSnapshotDescription,
        input: u16,
        original: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()>;

    fn finish(self: Box<Self>, _catalog: &mut CatalogContext) {}
}

pub(crate) struct SettingsOnly;

impl CatalogProjection for SettingsOnly {
    fn project(
        &mut self,
        catalog: &mut CatalogContext,
        _: &StateSnapshotDescription,
        _: u16,
        _: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()> {
        catalog.coverage.issue(Issue::PartialCatalog);
        Ok(())
    }
}

impl CatalogProjection for relational::Relations {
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

/// Bind owner-projected catalog rows to the common retained context and
/// original row positions. The envelope never supplies the row's meaning.
pub(crate) fn project_sqlite_catalog(
    context: &mut CatalogContext,
    native: &StateSnapshotDescription,
    input: u16,
    original: &dyn OriginalProjection<NativeProjection>,
) -> Result<bool> {
    use culprit_sqlite_knowledge::retained_catalog::{self, RecordedRow};

    let rows = original.records().iter().map(|row| {
        let catalog = match &row.row().record {
            TelemetryRecord::Operational(crate::Observation {
                body: crate::ObservationBody::CatalogCounters(point),
                ..
            }) => &point.catalog,
            TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                fact: ObjectDefinitionFact::NativeCatalog(point),
                ..
            }) => point.as_ref(),
            _ => return None,
        };
        Some(RecordedRow { identity: &catalog.identity, kind: &catalog.object_type, properties: &catalog.properties })
    });
    let Some(projected) = retained_catalog::project(&native.dataset.qualified_name()?, rows)? else { return Ok(false) };
    let complete = context.append_catalog(input, projected);
    context.coverage.record_native(native, input, complete)?;
    Ok(true)
}

impl CatalogContext {
    /// Join the portable catalog projection to the concrete snapshot and the original row receipts.
    pub(super) fn append_catalog(&mut self, input: u16, projected: culprit_protocol::ProjectedCatalog) -> bool {
        use culprit_protocol::ProjectedCatalogRow;
        for (positions, row) in projected.rows {
            let key = row.object_reference();
            match row {
                ProjectedCatalogRow::Table(table) => self.tables.push((*table).into()),
                ProjectedCatalogRow::Index(index) => self.indexes.push((*index).into()),
                ProjectedCatalogRow::Column(column) => self.columns.push(column),
                ProjectedCatalogRow::ForeignKey(key) => self.foreign_keys.push(key),
                ProjectedCatalogRow::Constraint(issue) => {
                    crate::catalog_projection::push_unique_constraint_issue(&mut self.constraints, issue)
                }
                ProjectedCatalogRow::ConstraintName { .. } => {}
                ProjectedCatalogRow::Statistics(stat) => self.statistics.push(stat),
                ProjectedCatalogRow::Sequence(sequence) => self.sequences.push(sequence),
            }
            for position in positions {
                self.provenance.record(key.clone(), input, position);
            }
        }
        projected.complete
    }

    pub(super) fn project(
        &mut self,
        input: u16,
        original: &dyn OriginalProjection<NativeProjection>,
        owner: &EngineId,
        projection: &mut dyn CatalogProjection,
    ) -> Result<()> {
        let native = original.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        if native.dataset != SnapshotDataset::Settings {
            self.provenance.bind(input, original)?;
            if super::super::native_operations::project_declared_catalog(self, native, input, original)? {
                return Ok(());
            }
            return projection.project(self, native, input, original);
        }
        let mut projected = true;
        for row in original.records() {
            let TelemetryRecord::Setting(setting) = &row.row().record else {
                projected = false;
                continue;
            };
            match settings::project_for_checks(original, setting, owner.clone()) {
                Ok(Some(setting)) => self.settings.push(setting),
                Ok(None) => {}
                Err(issue) => {
                    self.coverage.issue(issue);
                    projected = false;
                }
            }
        }
        self.coverage.record_native(native, input, projected)
    }
}

#[cfg(test)]
mod tests {
    use super::{CatalogContext, SnapshotDataset};
    use culprit_model::{SourceId, coverage::SourceState};
    use culprit_protocol::ProjectedCatalog;

    #[test]
    fn only_a_registered_constraint_interpreter_can_publish_complete_issue_coverage() {
        let roster = culprit_portable_roster::builtin_roster();
        for (engine, assesses_issues) in [
            (culprit_portable_roster::engine_ids::MYSQL, false),
            (culprit_portable_roster::engine_ids::POSTGRES, true),
            (culprit_portable_roster::engine_ids::YUGABYTE, true),
        ] {
            let mut catalog = CatalogContext::default();
            let empty = ProjectedCatalog { complete: true, rows: Vec::new() };
            for (input, dataset, source) in [
                (0, SnapshotDataset::ForeignKeys, culprit_model::coverage::sources::FOREIGN_KEYS),
                (1, SnapshotDataset::CheckConstraints, crate::source_id::CHECK_CONSTRAINTS),
            ] {
                catalog.coverage.record_declared(dataset, input, Some(SourceId::from_static(source)), &empty);
            }
            crate::native_spec(roster.require(&engine).unwrap()).retained_catalog().finish(&mut catalog);
            let mut sources = Vec::new();
            catalog.coverage.apply_to(&mut sources);
            let coverage = sources.iter().find(|row| row.source == crate::source_id::CONSTRAINTS);
            assert_eq!(coverage.map(|row| row.state), assesses_issues.then_some(SourceState::Empty), "{engine}");
        }
    }
}
