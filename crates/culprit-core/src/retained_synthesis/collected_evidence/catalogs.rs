//! Authenticated catalogs are acquisition-time context. They never reconstruct a historical execution schema.

use super::captures_of;
use super::{DeliveryProblem, Result, RetainedAccess};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::{NativeProjection, NativeRange};
use crate::{IndexStat, TableStat, telemetry::*};
use culprit_evidence::original_projection::catalog::selection::CatalogInputs;
use culprit_evidence::original_projection::catalog::{provenance::CatalogProvenance, rows::CatalogRows};
use culprit_model::LocalizedText;
use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef, synthesis_catalog::coverage::CatalogCoverage};
#[cfg_attr(
    not(engine_answers = "every"),
    expect(dead_code, reason = "The generic native adapter has no callers in a host without native engines.")
)]
mod reading;
pub use reading::{CatalogRules, ShownCatalog, catalog_section_in};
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
        let captures = captures_of(&engine.id());
        let companions = CatalogInputs::<NativeRange>::companions(primary, originals);
        captures.read_catalogs(companions.select(captures.catalog_policy(), engine.roster())?, &engine.id())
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
        let captures = captures_of(&engine.id());
        let selection = inputs.select(captures.catalog_policy(), engine.roster())?;
        Ok((captures.read_catalogs(selection, &engine.id())?, engine))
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

    /// The catalogs of which only a part was read, each with the reason.
    pub(super) fn left_out(&self) -> &[(SnapshotDataset, LocalizedText)] {
        self.coverage.left_out()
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
            &mut snapshot.closed,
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
