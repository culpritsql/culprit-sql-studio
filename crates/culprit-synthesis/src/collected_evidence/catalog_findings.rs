//! Standalone database catalog, index, constraint, sequence, and statistics captures feed pure schema/maintenance
//! checks without requiring a QueryHistory or StatementCounters capture.
use super::*;
use culprit_core::{
    Capability, CatalogObjectRef, DerivedContextIssue, Engine, Report, locate_error, source_id, telemetry::*,
};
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

pub fn supports_catalog_findings(original: &dyn OriginalProjection) -> bool {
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

pub fn analyze_catalog_originals(
    primary: &dyn OriginalProjection,
    originals: &[&dyn OriginalProjection],
    pipeline: &culprit_checks::Pipeline,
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
        origin: culprit_core::AnalysisOrigin::RetainedInput,
        catalogs: &empty_catalogs,
    };
    let mut snapshot = super::snapshot(primary, database.clone(), None, !primary.is_read_complete(), &policy);
    snapshot.taken_at = header.observed_until.clone();
    if database.engine != Engine::Sqlite {
        // Server engines record per-relation catalog sources (`tables`, `indexes`, `columns`, `foreign_keys`)
        // rather than SQLite's monolithic `catalog` source.
        snapshot.sources.retain(|entry| entry.source != source_id::CATALOG);
    }

    let context = catalogs::CatalogContext::from_catalog_primary(primary, originals)?;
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
    if projected_datasets.contains(&SnapshotDataset::Statistics)
        || (matches!(database.engine, Engine::Postgres | Engine::Yugabyte)
            && projected_datasets.contains(&SnapshotDataset::Tables))
    {
        grant_capability(&mut snapshot, Capability::Statistics);
    }

    let companion_inputs = admitted_inputs.iter().copied().filter(|&idx| idx > 0).collect();
    let report =
        run_retained_snapshot(snapshot, pipeline, culprit_core::AnalysisOrigin::RetainedInput, &mut limitations);
    Ok(RetainedCatalogAnalysis { report, limitations, companion_inputs, issues, provenance })
}

fn grant_capability(snapshot: &mut Snapshot, capability: Capability) {
    if !snapshot.server.capabilities.contains(&capability) {
        snapshot.server.capabilities.push(capability);
    }
    snapshot.server.missing.retain(|missing| missing.capability != capability);
}
