//! Authenticated catalogs are acquisition-time context. They never reconstruct a historical execution schema.
use super::*;
use culprit_core::{
    ColumnInfo, ConstraintIssue, ForeignKey, IndexStat, Setting, StatisticsInfo, TableStat, telemetry::*,
};
mod mssql;
mod non_mssql;
use mssql::partition_scope;
mod projection;
use mssql::relational;
pub mod selection;
pub mod settings;
use mssql::subjects;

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
    sequences: Vec<culprit_core::operations::SequenceCapacity>,
    table_positions: std::collections::BTreeMap<(u32, u32), usize>,
    table_options: Vec<relational::TableOption>,
    col_names_by_oid: std::collections::BTreeMap<(String, u32), String>,
    mysql_table_engines: std::collections::BTreeMap<String, String>,
    tables_had_has_pk: bool,
    projected_datasets: Vec<SnapshotDataset>,
    sources: Vec<SourceOutcome>,
    upsert_sources: Vec<SourceOutcome>,
    inputs: Vec<u16>,
    issues: Vec<culprit_core::DerivedContextIssue>,
    settings_complete: bool,
    provenance: super::CatalogProvenance,
}
impl CatalogContext {
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_originals(primary: &dyn OriginalProjection, originals: &[&dyn OriginalProjection]) -> Result<Self> {
        let fixture_roster = culprit_portable_roster::builtin_roster();
        Self::from_originals_with(
            primary,
            originals,
            RetainedAccess::resolve(Some(&fixture_roster), primary.source().target.engine())?,
        )
    }

    pub(crate) fn from_originals_with(
        primary: &dyn OriginalProjection,
        originals: &[&dyn OriginalProjection],
        engine: RetainedAccess<'_>,
    ) -> Result<Self> {
        let selection = selection::heads(primary, originals, engine)?;
        let mut context = Self::project_selection(primary, selection, engine)?;
        if !context.inputs.is_empty() {
            context.issue(culprit_core::DerivedContextIssue::AcquisitionCatalogOnly);
        }
        Ok(context)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_catalog_primary(
        primary: &dyn OriginalProjection,
        originals: &[&dyn OriginalProjection],
    ) -> Result<Self> {
        let fixture_roster = culprit_portable_roster::builtin_roster();
        Self::from_catalog_primary_with(
            primary,
            originals,
            RetainedAccess::resolve(Some(&fixture_roster), primary.source().target.engine())?,
        )
    }

    pub fn from_catalog_primary_in(
        primary: &dyn OriginalProjection,
        originals: &[&dyn OriginalProjection],
        roster: &Roster,
    ) -> Result<Self> {
        Self::select_catalog_primary(primary, originals, true, || {
            RetainedAccess::resolve(Some(roster), primary.source().target.engine())
        })
        .map(|(context, _)| context)
    }

    pub(super) fn from_catalog_primary_with(
        primary: &dyn OriginalProjection,
        originals: &[&dyn OriginalProjection],
        engine: RetainedAccess<'_>,
    ) -> Result<Self> {
        Self::select_catalog_primary(primary, originals, engine.roster().is_some(), || Ok(engine))
            .map(|(context, _)| context)
    }

    pub(super) fn select_catalog_primary<'r>(
        primary: &dyn OriginalProjection,
        originals: &[&dyn OriginalProjection],
        scoped: bool,
        admit: impl FnOnce() -> Result<RetainedAccess<'r>>,
    ) -> Result<(Self, RetainedAccess<'r>)> {
        let (selection, engine) = selection::heads_including_primary(primary, originals, || {
            if scoped {
                for original in std::iter::once(primary)
                    .chain(originals.iter().skip(1).copied().filter(|original| original.capture() != primary.capture()))
                {
                    if selection::dataset(original).is_some() {
                        validate_rows(original)?;
                    }
                }
            }
            let engine = admit()?;
            if let Some(roster) = engine.roster() {
                roster.admit_value(primary.source())?;
            }
            Ok(engine)
        })?;
        let context = Self::project_selection(primary, selection, engine)?;
        Ok((context, engine))
    }

    fn project_selection(
        primary: &dyn OriginalProjection,
        selection::CatalogSelection { originals: mut heads, mut issues }: selection::CatalogSelection<'_>,
        engine: RetainedAccess<'_>,
    ) -> Result<Self> {
        if let Some(roster) = engine.roster() {
            for (_, original) in &heads {
                validate_rows(*original)?;
            }
            for (_, original) in &heads {
                culprit_evidence::original_projection::admit_records_in(
                    original.source(),
                    original.records().iter().map(|row| row.row()),
                    roster,
                )?;
            }
        }
        heads.retain(|(_, original)| {
            let complete = complete(*original)
                && (selection::dataset(*original) != Some(SnapshotDataset::Partitions)
                    || partition_scope::complete(*original));
            if !complete && !issues.contains(&culprit_core::DerivedContextIssue::PartialCatalog) {
                issues.push(culprit_core::DerivedContextIssue::PartialCatalog);
            }
            complete
        });
        if !subjects::coherent(&heads) {
            heads.retain(|(_, original)| selection::dataset(*original) == Some(SnapshotDataset::Settings));
            issues.push(culprit_core::DerivedContextIssue::ChangedCatalogSubject);
        }
        heads.sort_by_key(|&(index, original)| (selection::dataset(original) == Some(SnapshotDataset::Indexes), index));
        let mut context = Self {
            primary: Some((primary.original().clone(), primary.source().target.clone())),
            issues,
            tables_had_has_pk: true,
            ..Default::default()
        };
        for (index, original) in heads {
            context.project(index, original, engine.id())?;
        }
        context.finish_relational_projection();
        Ok(context)
    }
    pub(super) fn require_primary(&self, original: &dyn OriginalProjection) -> Result<()> {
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
    pub fn issues(&self) -> &[culprit_core::DerivedContextIssue] {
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
    pub fn issue(&mut self, issue: culprit_core::DerivedContextIssue) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }
}

fn validate_rows(original: &dyn OriginalProjection) -> Result<()> {
    culprit_evidence::original_projection::validate_native_records(
        original.source(),
        original.records().iter().map(|row| row.row()),
    )
}

/// Successful delivery alone does not establish a complete native catalog population.
pub fn complete(original: &dyn OriginalProjection) -> bool {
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
