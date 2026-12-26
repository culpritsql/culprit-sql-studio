use super::{
    CatalogContext, ObjectDefinitionFact, ObjectDefinitionRecord, Result, SnapshotDataset, StateSnapshotDescription,
    TelemetryRecord,
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::invalid;
use culprit_evidence::original_projection::settings::projection::{self as settings, SettingUse};
use culprit_model::{EngineId, derived_diagnosis::DerivedContextIssue as Issue, locate_error};
use culprit_protocol::synthesis_catalog::CatalogPolicy;

/// Native joins are scoped to one admitted catalog selection. The completed
/// catalog only retains the material used by checks and its original provenance.
pub trait CatalogProjection {
    /// Which captures belong together. The collector asks before it reads them, and the analysis once more.
    fn scope(&self) -> CatalogPolicy;

    fn qualify(&self, _selection: &mut super::CatalogSelection<'_, TelemetryRecord>) {}

    fn project(
        &mut self,
        catalog: &mut CatalogContext,
        native: &StateSnapshotDescription,
        input: u16,
        original: &NativeProjection<'_>,
    ) -> Result<()>;

    fn finish(self: Box<Self>, _catalog: &mut CatalogContext) {}
}

pub(crate) struct SettingsOnly;

impl CatalogProjection for SettingsOnly {
    fn scope(&self) -> CatalogPolicy {
        CatalogPolicy { requires_local_owner_without_incarnation: false, shares_cluster_catalog: false, numbers: None }
    }

    fn project(
        &mut self,
        catalog: &mut CatalogContext,
        _: &StateSnapshotDescription,
        _: u16,
        _: &NativeProjection<'_>,
    ) -> Result<()> {
        catalog.coverage.issue(Issue::PartialCatalog);
        Ok(())
    }
}

/// Bind owner-projected catalog rows to the common retained context and
/// original row positions. The envelope never supplies the row's meaning.
pub(crate) fn project_sqlite_catalog(
    context: &mut CatalogContext,
    native: &StateSnapshotDescription,
    input: u16,
    original: &NativeProjection<'_>,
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
        Some(RecordedRow::from(catalog))
    });
    let Some(projected) = retained_catalog::project(&native.dataset, rows)? else { return Ok(false) };
    let complete = context.provenance.append(input, projected, &mut context.rows)?;
    context.coverage.record_native(native, input, complete)?;
    Ok(true)
}

impl CatalogContext {
    pub(super) fn project(
        &mut self,
        input: u16,
        original: &NativeProjection<'_>,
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
            match settings::project(original.source(), setting, owner, SettingUse::Advice) {
                Ok(Some(setting)) => self.rows.settings.push(setting),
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
    use culprit_model::coverage::SourceState;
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
            for (input, dataset) in [(0, SnapshotDataset::ForeignKeys), (1, SnapshotDataset::CheckConstraints)] {
                catalog.coverage.record_declared(dataset, input, &empty);
            }
            crate::native_spec(roster.require(&engine).unwrap()).retained_catalog().finish(&mut catalog);
            let mut sources = Vec::new();
            catalog.coverage.apply_to(&mut sources);
            let coverage = sources.iter().find(|row| row.source == crate::source_id::CONSTRAINTS);
            assert_eq!(coverage.map(|row| row.state), assesses_issues.then_some(SourceState::Empty), "{engine}");
        }
    }
}
