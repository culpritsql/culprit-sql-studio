use super::{
    CatalogContext, ObjectDefinitionFact, ObjectDefinitionRecord, Observation, ObservationBody, OriginalProjection,
    Result, SnapshotDataset, SourceState, SqlServerRelations, StateSnapshotDescription, TelemetryRecord, complete,
    non_mssql, relational, settings,
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::{invalid, native_operations, record_provenance};
use crate::source_id;
use crate::{DerivedContextIssue as Issue, EngineId, locate_error};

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
        catalog.issue(Issue::PartialCatalog);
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
        catalog.record_coverage(native, input, projected)
    }

    fn finish(self: Box<Self>, catalog: &mut CatalogContext) {
        catalog.finish_relational_projection(*self);
    }
}

impl CatalogProjection for culprit_mysql_knowledge::catalog::TableEngines {
    fn project(
        &mut self,
        catalog: &mut CatalogContext,
        native: &StateSnapshotDescription,
        input: u16,
        original: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()> {
        catalog.project_mysql_dataset(self, native.dataset, input, original)
    }
}

/// PostgreSQL and YugabyteDB share column-number joins and constraint coverage,
/// and use different native index and table contracts.
type PgDatasetProjector = fn(
    &mut CatalogContext,
    &mut non_mssql::PgRelations,
    SnapshotDataset,
    u16,
    &dyn OriginalProjection<NativeProjection>,
) -> Result<()>;

pub(crate) struct PgFamilyCatalog {
    relations: non_mssql::PgRelations,
    project: PgDatasetProjector,
}

impl PgFamilyCatalog {
    pub(crate) fn postgres() -> Self {
        Self { relations: Default::default(), project: CatalogContext::project_postgres_dataset }
    }

    pub(crate) fn yugabyte() -> Self {
        Self { relations: Default::default(), project: CatalogContext::project_yugabyte_dataset }
    }
}

impl CatalogProjection for PgFamilyCatalog {
    fn project(
        &mut self,
        catalog: &mut CatalogContext,
        native: &StateSnapshotDescription,
        input: u16,
        original: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()> {
        (self.project)(catalog, &mut self.relations, native.dataset, input, original)
    }

    fn finish(self: Box<Self>, catalog: &mut CatalogContext) {
        if catalog.projected_datasets.contains(&SnapshotDataset::ForeignKeys)
            && catalog.projected_datasets.contains(&SnapshotDataset::CheckConstraints)
        {
            catalog.set_canonical_source(crate::source_id::CONSTRAINTS, catalog.constraints.is_empty(), false);
        }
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
    use crate::CatalogObjectRef;
    use culprit_sqlite_knowledge::retained_catalog::{self, CatalogRow, RecordedRow};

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
    for (positions, row) in projected.rows {
        let key = match row {
            CatalogRow::Table(table) => {
                let key = CatalogObjectRef::Table { schema: table.schema.clone(), table: table.name.clone() };
                context.tables.push(table.into());
                key
            }
            CatalogRow::Index(index) => {
                let key = CatalogObjectRef::Index {
                    schema: index.schema.clone(),
                    table: index.table.clone(),
                    index: index.name.clone(),
                };
                context.indexes.push(index.into());
                key
            }
            CatalogRow::Column(column) => {
                let key = CatalogObjectRef::Column {
                    schema: column.schema.clone(),
                    table: column.table.clone(),
                    column: column.name.clone(),
                };
                context.columns.push(column);
                key
            }
            CatalogRow::ForeignKey(foreign_key) => {
                let key = CatalogObjectRef::ForeignKey {
                    schema: foreign_key.schema.clone(),
                    table: foreign_key.table.clone(),
                    name: foreign_key.name.clone(),
                };
                context.foreign_keys.push(foreign_key);
                key
            }
        };
        for position in positions {
            super::super::record_provenance(&mut context.provenance, key.clone(), input, position);
        }
    }
    context.record_coverage(native, input, projected.complete)?;
    Ok(true)
}

impl CatalogContext {
    pub(super) fn project(
        &mut self,
        input: u16,
        original: &dyn OriginalProjection<NativeProjection>,
        owner: &EngineId,
        projection: &mut dyn CatalogProjection,
    ) -> Result<()> {
        let native = original.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        if !complete(original) {
            self.issue(Issue::PartialCatalog);
            return Ok(());
        }
        if native.dataset != SnapshotDataset::Settings {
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
                    self.issue(issue);
                    projected = false;
                }
            }
        }
        self.record_coverage(native, input, projected)
    }

    fn record_coverage(&mut self, native: &StateSnapshotDescription, input: u16, projected: bool) -> Result<()> {
        if !projected {
            self.issue(Issue::PartialCatalog);
        }
        self.settings_complete = native.dataset == SnapshotDataset::Settings && projected || self.settings_complete;
        if projected {
            self.projected_datasets.push(native.dataset);
        }
        self.inputs.push(input);
        for coverage in &native.sources {
            let mut outcome = crate::retained_synthesis::collected_resources::read_outcome(
                coverage,
                coverage.records as usize,
                true,
            )?;
            if !projected && matches!(outcome.state, SourceState::Collected | SourceState::Empty) {
                outcome.state = SourceState::Partial;
                outcome.reason =
                    Some(crate::LocalizedText::new(crate::message!("view.synthesis.context.catalog_projection")));
            }
            self.sources.push(outcome);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CatalogContext, CatalogProjection, EngineId, Issue, NativeProjection, ObjectDefinitionFact,
        ObjectDefinitionRecord, Observation, ObservationBody, OriginalProjection, PgDatasetProjector, PgFamilyCatalog,
        Result, SettingsOnly, SnapshotDataset, SourceState, SqlServerRelations, StateSnapshotDescription,
        TelemetryRecord, complete, invalid, locate_error, native_operations, non_mssql, record_provenance, relational,
        settings, source_id,
    };
    use crate::DerivedContextIssue;
    use crate::retained_synthesis::collected_evidence::catalogs;

    #[test]
    fn only_a_registered_constraint_interpreter_can_publish_complete_issue_coverage() {
        let roster = culprit_portable_roster::builtin_roster();
        for (engine, assesses_issues) in [
            (crate::engine_ids::MYSQL, false),
            (crate::engine_ids::POSTGRES, true),
            (crate::engine_ids::YUGABYTE, true),
        ] {
            let mut catalog = CatalogContext::default();
            catalog.projected_datasets.extend([SnapshotDataset::ForeignKeys, SnapshotDataset::CheckConstraints]);
            catalog.set_canonical_source(crate::source_id::FOREIGN_KEYS, true, false);
            catalog.set_canonical_source(crate::source_id::CHECK_CONSTRAINTS, true, false);
            crate::native_spec(roster.require(&engine).unwrap()).retained_catalog().finish(&mut catalog);
            let coverage = catalog.upsert_sources.iter().find(|row| row.source == crate::source_id::CONSTRAINTS);
            assert_eq!(coverage.map(|row| row.state), assesses_issues.then_some(SourceState::Empty), "{engine}");
        }
    }
}
