//! Standalone database catalog, index, constraint, sequence, and statistics captures feed pure schema/maintenance
//! checks without requiring a QueryHistory or StatementCounters capture.
use super::{
    AnalysisOrigin, AnalysisPolicy, OriginalProjection, Result, RetainedAccess, Roster, catalogs,
    finish_retained_report, invalid,
};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::NativeProjection;
use crate::{Report, telemetry::*};
use culprit_evidence::original_projection::analysis::report_limitations;
use culprit_evidence::original_projection::catalog::{CatalogSource, provenance::CatalogProvenance};
use culprit_model::derived_diagnosis::CollectedAnalysisLimitation;
use culprit_model::{Capability, derived_diagnosis::DerivedContextIssue, locate_error};
use culprit_protocol::derived_diagnosis::DerivedFindingScope;

pub struct RetainedCatalogAnalysis {
    pub report: Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    pub companion_inputs: Vec<u16>,
    pub issues: Vec<DerivedContextIssue>,
    pub provenance: CatalogProvenance,
}

pub fn supports_catalog_findings(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    original.source().supports_standalone_catalog()
}

pub fn analyze_catalog_originals_in(
    primary: &dyn OriginalProjection<NativeProjection>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    owner: culprit_model::ResolvedEngine,
) -> Result<RetainedCatalogAnalysis> {
    if !supports_catalog_findings(primary) {
        return Err(locate_error!(invalid()));
    }
    let (context, engine) = catalogs::CatalogContext::select_catalog_primary(primary, originals, || {
        RetainedAccess::bind(roster, owner, primary.source().target.engine())
    })?;
    analyze_selected(primary, context, pipeline, engine)
}

pub(in crate::retained_synthesis) fn analyze_selected(
    primary: &dyn OriginalProjection<NativeProjection>,
    context: catalogs::CatalogContext,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    engine: RetainedAccess<'_>,
) -> Result<RetainedCatalogAnalysis> {
    context.require_primary(primary)?;
    let source = primary.source();
    let database = source.target.database().ok_or_else(|| locate_error!(invalid()))?.clone();
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let analysis_key = primary.original().key()?;
    let empty_catalogs = catalogs::CatalogContext::default();
    let policy = AnalysisPolicy {
        analysis_key: &analysis_key,
        pipeline,
        origin: culprit_model::analysis_provenance::AnalysisOrigin::RetainedInput,
        catalogs: &empty_catalogs,
    };
    let mut snapshot = super::snapshot(primary, database, None, !primary.is_read_complete(), &policy, engine)?;
    snapshot.taken_at = header.observed_until.clone();

    context.apply(&mut snapshot);
    let projected_datasets = context.projected_datasets();
    let mut limitations = report_limitations(&DerivedFindingScope::Catalog, context.settings_complete());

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

    let companion_inputs = context.inputs().iter().copied().filter(|&idx| idx > 0).collect();
    let issues = context.issues().to_vec();
    let provenance = context.into_provenance();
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
