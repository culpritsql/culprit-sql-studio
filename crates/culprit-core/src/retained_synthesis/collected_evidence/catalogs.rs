//! Authenticated catalogs are acquisition-time context. They never reconstruct a historical execution schema.

use super::{DeliveryProblem, Result, RetainedAccess};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::{NativeProjection, NativeRange};
use crate::{IndexStat, TableStat, telemetry::*};
use culprit_evidence::original_projection::catalog::selection::{CatalogInputs, CatalogSelection};
use culprit_evidence::original_projection::catalog::{provenance::CatalogProvenance, rows::CatalogRows};
use culprit_protocol::{
    CollectionTarget, DiagnosticCaptureRef,
    synthesis_catalog::{CatalogRole, coverage::CatalogCoverage},
};
pub(crate) mod bindings;
mod mssql;
mod projection;
pub use projection::CatalogProjection;
pub(crate) use projection::{SettingsOnly, project_sqlite_catalog};
mod selection;
mod settings;

#[derive(Default)]
pub struct CatalogContext {
    primary: Option<(DiagnosticCaptureRef, CollectionTarget)>,
    rows: CatalogRows<TableStat, IndexStat>,
    coverage: CatalogCoverage<SnapshotDataset>,
    pub(in crate::retained_synthesis) provenance: CatalogProvenance,
}
impl CatalogContext {
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_originals_in(
        primary: &NativeProjection<'_>,
        originals: &[&NativeProjection<'_>],
        roster: &super::Roster,
    ) -> Result<Self> {
        Self::from_originals_with(
            primary,
            originals,
            RetainedAccess::resolve(roster, primary.source().target.engine())?,
        )
    }

    pub(crate) fn from_originals_with(
        primary: &NativeProjection<'_>,
        originals: &[&NativeProjection<'_>],
        engine: RetainedAccess<'_>,
    ) -> Result<Self> {
        let projection = crate::native_spec(engine.owner()).retained_catalog();
        let selection =
            CatalogInputs::<NativeRange>::companions(primary, originals).select(projection.scope(), engine.roster())?;
        Self::project_selection(selection, &engine.id(), projection)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_catalog_primary_in(
        primary: &NativeProjection<'_>,
        originals: &[&NativeProjection<'_>],
        roster: &super::Roster,
    ) -> Result<Self> {
        Self::select_catalog_primary(primary, originals, || {
            RetainedAccess::resolve(roster, primary.source().target.engine())
        })
        .map(|(context, _)| context)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn select_catalog_primary<'r>(
        primary: &NativeProjection<'_>,
        originals: &[&NativeProjection<'_>],
        admit: impl FnOnce() -> Result<RetainedAccess<'r>>,
    ) -> Result<(Self, RetainedAccess<'r>)> {
        let inputs = CatalogInputs::<NativeRange>::standalone(primary, originals)?;
        let engine = admit()?;
        let projection = crate::native_spec(engine.owner()).retained_catalog();
        let selection = inputs.select(projection.scope(), engine.roster())?;
        let context = Self::project_selection(selection, &engine.id(), projection)?;
        Ok((context, engine))
    }

    pub(in crate::retained_synthesis) fn project_selection(
        mut selection: CatalogSelection<'_, TelemetryRecord>,
        owner: &culprit_model::EngineId,
        mut projection: Box<dyn CatalogProjection>,
    ) -> Result<Self> {
        let primary = selection.primary();
        let role = selection.role();
        projection.qualify(&mut selection);
        let selected = selection.into_parts();
        let mut context = Self {
            primary: Some((primary.original().clone(), primary.source().target.clone())),
            coverage: CatalogCoverage::with_issues(selected.issues),
            provenance: CatalogProvenance::without(selected.replaced),
            ..Default::default()
        };
        for (index, original) in selected.originals {
            context.project(index, original, owner, projection.as_mut())?;
        }
        projection.finish(&mut context);
        if matches!(role, CatalogRole::Companion) && !context.inputs().is_empty() {
            context.coverage.issue(culprit_model::derived_diagnosis::DerivedContextIssue::AcquisitionCatalogOnly);
        }
        Ok(context)
    }
    pub(super) fn require_primary(&self, original: &NativeProjection<'_>) -> Result<()> {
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
    #[cfg(any(test, feature = "test-support"))]
    pub fn projected_datasets(&self) -> &[SnapshotDataset] {
        self.coverage.datasets()
    }
    pub fn issues(&self) -> &[culprit_model::derived_diagnosis::DerivedContextIssue] {
        self.coverage.issues()
    }

    /// The sources that these catalogs brought.
    pub(super) fn sources(&self) -> impl Iterator<Item = &culprit_model::SourceId> {
        self.coverage.recorded()
    }

    pub(super) fn indexes_complete(&self) -> bool {
        self.coverage.datasets().contains(&SnapshotDataset::Indexes)
    }

    pub fn settings_complete(&self) -> bool {
        self.coverage.datasets().contains(&SnapshotDataset::Settings)
    }

    /// A companion is shared across independently evaluated workload populations.
    /// Its acquisition-time rows never grant standalone capabilities.
    pub fn apply(&self, snapshot: &mut Snapshot) {
        self.coverage.apply_to(&mut snapshot.sources);
        install_rows(snapshot, self.rows.clone());
    }

    /// A standalone analysis consumes its only copy of the catalog.
    pub(super) fn apply_primary(self, snapshot: &mut Snapshot, tables_prove_statistics: bool) -> CatalogProvenance {
        self.coverage.apply_to(&mut snapshot.sources);
        self.coverage.standalone_capabilities(tables_prove_statistics).apply_to(
            &mut snapshot.server,
            &mut snapshot.notes,
            &mut snapshot.sources,
        );
        install_rows(snapshot, self.rows);
        self.provenance
    }
}

fn install_rows(snapshot: &mut Snapshot, rows: CatalogRows<TableStat, IndexStat>) {
    snapshot.tables = rows.tables;
    snapshot.indexes = rows.indexes;
    snapshot.columns = rows.columns;
    snapshot.statistics = rows.statistics;
    snapshot.settings = rows.settings;
    snapshot.foreign_keys = rows.foreign_keys;
    snapshot.constraints = rows.constraints;
    if !rows.sequences.is_empty() {
        snapshot.set_sequences(rows.sequences);
    }
}
