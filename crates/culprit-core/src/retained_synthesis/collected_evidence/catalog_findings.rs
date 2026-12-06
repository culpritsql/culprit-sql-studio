//! Standalone database catalog, index, constraint, sequence, and statistics captures feed pure schema/maintenance
//! checks without requiring a QueryHistory or StatementCounters capture.
use super::{
    AnalysisOrigin, AnalysisPolicy, CollectedAnalysisLimit, CollectedAnalysisLimitation, OriginalProjection, Result,
    RetainedAccess, Roster, catalogs, finish_retained_report, invalid, limit, snapshot,
};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::NativeProjection;
use crate::{Capability, CatalogObjectRef, DerivedContextIssue, Report, locate_error, telemetry::*};
use std::collections::BTreeMap;

pub type CatalogProvenance = BTreeMap<CatalogObjectRef, Vec<(u16, usize)>>;

pub fn record_provenance(map: &mut CatalogProvenance, key: CatalogObjectRef, input: u16, position: usize) {
    let entries = map.entry(key).or_default();
    if !entries.contains(&(input, position)) {
        entries.push((input, position));
    }
}

pub struct RetainedCatalogAnalysis {
    pub report: Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    pub companion_inputs: Vec<u16>,
    pub issues: Vec<DerivedContextIssue>,
    pub provenance: CatalogProvenance,
}

pub fn supports_catalog_findings(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    original.source().target.database().is_some()
        && original.source().observation.snapshot().is_some_and(|snapshot| {
            matches!(
                snapshot.dataset,
                SnapshotDataset::Tables
                    | SnapshotDataset::Indexes
                    | SnapshotDataset::Columns
                    | SnapshotDataset::Statistics
                    | SnapshotDataset::ForeignKeys
                    | SnapshotDataset::CheckConstraints
                    | SnapshotDataset::Triggers
                    | SnapshotDataset::Partitions
                    | SnapshotDataset::Sequences
            )
        })
}

#[cfg(any(test, feature = "test-support"))]
pub fn analyze_catalog_originals(
    primary: &dyn OriginalProjection<NativeProjection>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
) -> Result<RetainedCatalogAnalysis> {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&primary.source().target.engine())?;
    analyze_catalog_originals_in(primary, originals, pipeline, &roster, owner)
}

pub fn analyze_catalog_originals_in(
    primary: &dyn OriginalProjection<NativeProjection>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    owner: crate::ResolvedEngine,
) -> Result<RetainedCatalogAnalysis> {
    analyze_catalog_originals_impl(primary, originals, pipeline, Some((roster, owner)))
}

fn analyze_catalog_originals_impl(
    primary: &dyn OriginalProjection<NativeProjection>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    admitted: Option<(&Roster, crate::ResolvedEngine)>,
) -> Result<RetainedCatalogAnalysis> {
    let source = primary.source();
    let database = source.target.database().ok_or_else(|| locate_error!(invalid()))?.clone();
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    if !supports_catalog_findings(primary)
        || !source.partition_is_consistent()
        || !source.partition.is_qualified()
        || !primary.original().is_valid()
        || !header.is_valid()
        || primary.records().len() > header.records as usize
    {
        return Err(locate_error!(invalid()));
    }

    let (context, engine) =
        catalogs::CatalogContext::select_catalog_primary(primary, originals, admitted.is_some(), || match admitted {
            Some((roster, owner)) => RetainedAccess::bind(roster, owner, database.engine.clone()),
            None => Err(crate::EngineRefusal::InvalidSource.into()),
        })?;

    let mut limitations = vec![
        limit(None, CollectedAnalysisLimit::MissingCurrentServerMetadata),
        limit(None, CollectedAnalysisLimit::MissingSettings),
        limit(None, CollectedAnalysisLimit::MissingResourceMeasurements),
    ];
    let analysis_key = primary.original().key()?;
    let empty_catalogs = catalogs::CatalogContext::default();
    let policy = AnalysisPolicy {
        analysis_key: &analysis_key,
        pipeline,
        origin: crate::AnalysisOrigin::RetainedInput,
        catalogs: &empty_catalogs,
    };
    let mut snapshot = super::snapshot(primary, database, None, !primary.is_read_complete(), &policy, engine)?;
    snapshot.taken_at = header.observed_until.clone();

    context.apply(&mut snapshot);
    let admitted_inputs = context.inputs().to_vec();
    let projected_datasets = context.projected_datasets().to_vec();
    let issues = context.issues().to_vec();
    let settings_complete = context.settings_complete();
    let provenance = context.provenance().clone();

    if settings_complete {
        limitations.retain(|limitation| limitation.reason != CollectedAnalysisLimit::MissingSettings);
    }

    // Grant structural schema/statistics capabilities only when complete datasets were admitted.
    // IndexUsage remains withheld so a point catalog capture never claims 7-day multi-replica index absence.
    if projected_datasets.iter().any(|ds| matches!(ds, SnapshotDataset::Tables | SnapshotDataset::Indexes)) {
        grant_capability(&mut snapshot, Capability::TableStats);
    }
    let tables_prove_statistics = engine.owner().tables_dataset_proves_statistics_coverage();
    if projected_datasets.contains(&SnapshotDataset::Statistics)
        || (tables_prove_statistics && projected_datasets.contains(&SnapshotDataset::Tables))
    {
        grant_capability(&mut snapshot, Capability::Statistics);
    }

    let companion_inputs = admitted_inputs.iter().copied().filter(|&idx| idx > 0).collect();
    let report =
        finish_retained_report(engine.run(pipeline, snapshot)?, AnalysisOrigin::RetainedInput, &mut limitations);
    Ok(RetainedCatalogAnalysis { report, limitations, companion_inputs, issues, provenance })
}

fn grant_capability(snapshot: &mut Snapshot, capability: Capability) {
    if !snapshot.server.capabilities.contains(&capability) {
        snapshot.server.capabilities.push(capability);
    }
    snapshot.server.missing.retain(|missing| missing.capability != capability);
}
