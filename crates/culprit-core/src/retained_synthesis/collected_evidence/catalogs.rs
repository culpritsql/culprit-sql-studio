//! Authenticated catalogs are acquisition-time context. They never reconstruct a historical execution schema.

use super::{DeliveryProblem, OriginalProjection, Result, RetainedAccess, Roster, SourceOutcome, SourceState};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::NativeProjection;
use crate::{IndexStat, TableStat, telemetry::*};
use culprit_model::catalog::{ColumnInfo, ConstraintIssue, ForeignKey, Setting, StatisticsInfo};
use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef};
mod bindings;
mod mssql;
mod projection;
use mssql::relational;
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
    projected_datasets: Vec<SnapshotDataset>,
    sources: Vec<SourceOutcome>,
    upsert_sources: Vec<SourceOutcome>,
    inputs: Vec<u16>,
    issues: Vec<culprit_model::derived_diagnosis::DerivedContextIssue>,
    settings_complete: bool,
    provenance: super::CatalogProvenance,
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
        let selection = selection::heads(primary, originals, engine)?;
        for (_, original) in &selection.originals {
            validate_rows(*original)?;
        }
        let mut context = Self::project_selection(primary, selection, engine)?;
        if !context.inputs.is_empty() {
            context.issue(culprit_model::derived_diagnosis::DerivedContextIssue::AcquisitionCatalogOnly);
        }
        Ok(context)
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
        let (selection, engine) = selection::heads_including_primary(primary, originals, || {
            for original in std::iter::once(primary)
                .chain(originals.iter().skip(1).copied().filter(|original| original.capture() != primary.capture()))
            {
                if selection::dataset(original).is_some() {
                    validate_rows(original)?;
                }
            }
            let engine = admit()?;
            engine.roster().admit_value(primary.source())?;
            Ok(engine)
        })?;
        let context = Self::project_selection(primary, selection, engine)?;
        Ok((context, engine))
    }

    fn project_selection(
        primary: &dyn OriginalProjection<NativeProjection>,
        selection::CatalogSelection { originals: mut heads, mut issues }: selection::CatalogSelection<'_>,
        engine: RetainedAccess<'_>,
    ) -> Result<Self> {
        // Both admission paths have validated the native payloads. Require the exact
        // corresponding receipts before a selected clock may supply context.
        for (_, original) in &heads {
            let source = original.source();
            culprit_evidence::original_projection::references::validate_projection(
                *original,
                &source.captured_range()?.scope_id,
                source.observation.collection().streams(),
            )?;
        }
        for (_, original) in &heads {
            culprit_evidence::original_projection::admit_records_in(
                original.source(),
                original.records().iter().map(|row| row.row()),
                engine.roster(),
            )?;
        }
        heads.retain(|(_, original)| {
            let complete = complete(*original)
                && (selection::dataset(*original) != Some(SnapshotDataset::Partitions)
                    || Self::partition_scope_is_complete(*original));
            if !complete && !issues.contains(&culprit_model::derived_diagnosis::DerivedContextIssue::PartialCatalog) {
                issues.push(culprit_model::derived_diagnosis::DerivedContextIssue::PartialCatalog);
            }
            complete
        });
        if !Self::relational_subjects_are_coherent(&heads) {
            heads.retain(|(_, original)| selection::dataset(*original) == Some(SnapshotDataset::Settings));
            issues.push(culprit_model::derived_diagnosis::DerivedContextIssue::ChangedCatalogSubject);
        }
        heads.sort_by_key(|&(index, original)| (selection::dataset(original) == Some(SnapshotDataset::Indexes), index));
        let mut context = Self {
            primary: Some((primary.original().clone(), primary.source().target.clone())),
            issues,
            ..Default::default()
        };
        let owner = engine.id();
        let mut projection = crate::native_spec(engine.owner()).retained_catalog();
        for (index, original) in heads {
            context.project(index, original, &owner, projection.as_mut())?;
        }
        projection.finish(&mut context);
        context.inputs.sort_unstable();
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
        &self.inputs
    }
    pub fn projected_datasets(&self) -> &[SnapshotDataset] {
        &self.projected_datasets
    }
    pub fn issues(&self) -> &[culprit_model::derived_diagnosis::DerivedContextIssue] {
        &self.issues
    }
    pub fn settings_complete(&self) -> bool {
        self.settings_complete
    }
    pub fn provenance(&self) -> &super::CatalogProvenance {
        &self.provenance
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
        for source in &self.sources {
            if let Some(existing) = snapshot.sources.iter_mut().find(|existing| existing.source == source.source) {
                *existing = source.clone();
            }
        }
        for source in &self.upsert_sources {
            if let Some(existing) = snapshot.sources.iter_mut().find(|existing| existing.source == source.source) {
                *existing = source.clone();
            } else {
                snapshot.sources.push(source.clone());
            }
        }
        // These remain acquisition-time points with their independent clocks. Retained object metadata
        // lacks module bodies/UTC DDL times and full current server/schema prerequisites remain absent.
        // No TableStats capability or fresh executable advice is granted by these projections.
    }
    pub fn issue(&mut self, issue: culprit_model::derived_diagnosis::DerivedContextIssue) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }
}

fn validate_rows(original: &dyn OriginalProjection<NativeProjection>) -> Result<()> {
    culprit_evidence::original_projection::validate_native_records(
        original.source(),
        original.records().iter().map(|row| row.row()),
    )
}

/// Successful delivery alone does not establish a complete native catalog population.
pub fn complete(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    let mut native_keys = std::collections::BTreeSet::new();
    original.is_read_complete()
        && original
            .records()
            .iter()
            .all(|row| serde_json::to_vec(&row.row().record.native_identity()).is_ok_and(|key| native_keys.insert(key)))
        && original.source().observation.snapshot().is_some_and(|native| {
            native.is_valid()
                && native.sources.iter().any(|source| {
                    source.complete_scope && matches!(source.state, SourceState::Collected | SourceState::Empty)
                })
                && original.records().len() == native.records as usize
                && native.sources.iter().all(|source| {
                    source.complete_scope && matches!(source.state, SourceState::Collected | SourceState::Empty)
                        || source.state == SourceState::NotApplicable
                })
        })
}
