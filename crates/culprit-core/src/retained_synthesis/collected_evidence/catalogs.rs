//! Authenticated catalogs are acquisition-time context. They never reconstruct a historical execution schema.

use super::{DeliveryProblem, OriginalProjection, Result, RetainedAccess, Roster};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::{NativeProjection, NativeRange};
use crate::{IndexStat, TableStat, telemetry::*};
use culprit_evidence::original_projection::catalog::provenance::CatalogProvenance;
use culprit_evidence::original_projection::catalog::selection::{CatalogInputs, CatalogSelection};
use culprit_model::catalog::{ColumnInfo, ConstraintIssue, ForeignKey, Setting, StatisticsInfo};
use culprit_protocol::{
    CollectionTarget, DiagnosticCaptureRef,
    synthesis_catalog::{CatalogRole, coverage::CatalogCoverage},
};
mod bindings;
mod mssql;
mod projection;
pub(crate) use mssql::relational::Relations as SqlServerRelations;
pub use projection::CatalogProjection;
pub(crate) use projection::{SettingsOnly, project_sqlite_catalog};
pub mod selection;
pub mod settings;

#[derive(Default)]
pub struct CatalogContext {
    primary: Option<(DiagnosticCaptureRef, CollectionTarget)>,
    tables: Vec<TableStat>,
    indexes: Vec<IndexStat>,
    columns: Vec<ColumnInfo>,
    statistics: Vec<StatisticsInfo>,
    settings: Vec<Setting>,
    foreign_keys: Vec<ForeignKey>,
    constraints: Vec<ConstraintIssue>,
    sequences: Vec<culprit_model::resources::SequenceCapacity>,
    coverage: CatalogCoverage<SnapshotDataset>,
    pub(in crate::retained_synthesis) provenance: CatalogProvenance,
}
impl CatalogContext {
    pub fn from_originals_in(
        primary: &dyn OriginalProjection<NativeProjection>,
        originals: &[&dyn OriginalProjection<NativeProjection>],
        roster: &Roster,
    ) -> Result<Self> {
        Self::from_originals_with(
            primary,
            originals,
            RetainedAccess::resolve(roster, primary.source().target.engine())?,
        )
    }

    pub(crate) fn from_originals_with(
        primary: &dyn OriginalProjection<NativeProjection>,
        originals: &[&dyn OriginalProjection<NativeProjection>],
        engine: RetainedAccess<'_>,
    ) -> Result<Self> {
        let selection = CatalogInputs::<NativeRange>::companions(primary, originals)
            .select(selection::policy(engine), engine.roster())?;
        Self::project_selection(selection, engine)
    }

    pub fn from_catalog_primary_in(
        primary: &dyn OriginalProjection<NativeProjection>,
        originals: &[&dyn OriginalProjection<NativeProjection>],
        roster: &Roster,
    ) -> Result<Self> {
        Self::select_catalog_primary(primary, originals, || {
            RetainedAccess::resolve(roster, primary.source().target.engine())
        })
        .map(|(context, _)| context)
    }

    pub(super) fn select_catalog_primary<'r>(
        primary: &dyn OriginalProjection<NativeProjection>,
        originals: &[&dyn OriginalProjection<NativeProjection>],
        admit: impl FnOnce() -> Result<RetainedAccess<'r>>,
    ) -> Result<(Self, RetainedAccess<'r>)> {
        let inputs = CatalogInputs::<NativeRange>::standalone(primary, originals)?;
        let engine = admit()?;
        let selection = inputs.select(selection::policy(engine), engine.roster())?;
        let context = Self::project_selection(selection, engine)?;
        Ok((context, engine))
    }

    pub(in crate::retained_synthesis) fn project_selection(
        mut selection: CatalogSelection<'_, TelemetryRecord>,
        engine: RetainedAccess<'_>,
    ) -> Result<Self> {
        let primary = selection.primary();
        let role = selection.role();
        let mut projection = crate::native_spec(engine.owner()).retained_catalog();
        projection.qualify(&mut selection);
        let (heads, issues) = selection.into_parts();
        let mut context = Self {
            primary: Some((primary.original().clone(), primary.source().target.clone())),
            coverage: CatalogCoverage::with_issues(issues),
            ..Default::default()
        };
        let owner = engine.id();
        for (index, original) in heads {
            context.project(index, original, &owner, projection.as_mut())?;
        }
        projection.finish(&mut context);
        if matches!(role, CatalogRole::Companion) && !context.inputs().is_empty() {
            context.coverage.issue(culprit_model::derived_diagnosis::DerivedContextIssue::AcquisitionCatalogOnly);
        }
        Ok(context)
    }
    pub(super) fn require_primary(&self, original: &dyn OriginalProjection<NativeProjection>) -> Result<()> {
        if self
            .primary
            .as_ref()
            .is_some_and(|(receipt, target)| receipt != original.original() || target != &original.source().target)
        {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(())
    }

    pub fn inputs(&self) -> &[u16] {
        self.coverage.inputs()
    }
    pub fn projected_datasets(&self) -> &[SnapshotDataset] {
        self.coverage.datasets()
    }
    pub fn issues(&self) -> &[culprit_model::derived_diagnosis::DerivedContextIssue] {
        self.coverage.issues()
    }
    fn has_constraint_inputs(&self) -> bool {
        self.projected_datasets().contains(&SnapshotDataset::ForeignKeys)
            && self.projected_datasets().contains(&SnapshotDataset::CheckConstraints)
    }

    pub fn settings_complete(&self) -> bool {
        self.coverage.datasets().contains(&SnapshotDataset::Settings)
    }
    pub(super) fn into_provenance(self) -> CatalogProvenance {
        self.provenance
    }
    pub fn apply(&self, snapshot: &mut Snapshot) {
        snapshot.tables = self.tables.clone();
        snapshot.indexes = self.indexes.clone();
        snapshot.columns = self.columns.clone();
        snapshot.statistics = self.statistics.clone();
        snapshot.settings = self.settings.clone();
        snapshot.foreign_keys = self.foreign_keys.clone();
        snapshot.constraints = self.constraints.clone();
        if !self.sequences.is_empty() {
            snapshot.set_sequences(self.sequences.clone());
        }
        self.coverage.apply_to(&mut snapshot.sources);
        // These remain acquisition-time points with their independent clocks. Retained object metadata
        // lacks module bodies/UTC DDL times and full current server/schema prerequisites remain absent.
        // No TableStats capability or fresh executable advice is granted by these projections.
    }
}
