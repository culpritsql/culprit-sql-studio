//! Standalone database catalog, index, constraint, sequence, and statistics captures feed pure schema/maintenance
//! checks without requiring a QueryHistory or StatementCounters capture.
use super::{AnalysisOrigin, AnalysisPolicy, Result, RetainedAccess, catalogs, finish_retained_report, invalid};
use crate::Report;
use crate::evidence::NativeProjection;
use culprit_check_kit::Contributions;
use culprit_evidence::original_projection::analysis::report_limitations;
use culprit_evidence::original_projection::catalog::provenance::CatalogProvenance;
use culprit_model::derived_diagnosis::CollectedAnalysisLimitation;
use culprit_model::{
    derived_diagnosis::DerivedContextIssue,
    ledger::{EarlierPages, HourPage},
    locate_error,
};
use culprit_protocol::{DatasetFields, derived_diagnosis::DerivedFindingScope};

pub struct RetainedCatalogAnalysis {
    pub report: Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    pub companion_inputs: Vec<u16>,
    pub issues: Vec<DerivedContextIssue>,
    pub provenance: CatalogProvenance,
    /// For how long nobody read the indexes, for the next capture of them.
    pub unread: Option<HourPage>,
}

#[cfg(any(test, feature = "test-support"))]
pub fn analyze_catalog_originals_in(
    primary: &NativeProjection<'_>,
    originals: &[&NativeProjection<'_>],
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &super::Roster,
    owner: culprit_model::Engine,
) -> Result<RetainedCatalogAnalysis> {
    use culprit_evidence::original_projection::catalog::CatalogSource;
    if !primary.source().supports_standalone_catalog() {
        return Err(locate_error!(invalid()));
    }
    let (context, engine) = catalogs::CatalogContext::select_catalog_primary(primary, originals, || {
        RetainedAccess::bind(roster, owner, primary.source().target.engine())
    })?;
    analyze_selected(primary, context, None, pipeline, engine)
}

/// `earlier` is what the same source read before. `None` where nobody keeps it.
pub(in crate::retained_synthesis) fn analyze_selected(
    primary: &NativeProjection<'_>,
    context: catalogs::CatalogContext,
    earlier: Option<&EarlierPages>,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    engine: RetainedAccess<'_>,
) -> Result<RetainedCatalogAnalysis> {
    context.require_primary(primary)?;
    let source = primary.source();
    if source.target.database().is_none() {
        return Err(locate_error!(invalid()));
    }
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let analysis_key = primary.original().key()?;
    let empty_catalogs = catalogs::CatalogContext::default();
    let policy = AnalysisPolicy {
        analysis_key: &analysis_key,
        pipeline,
        origin: culprit_model::analysis_provenance::AnalysisOrigin::RetainedInput,
        catalogs: &empty_catalogs,
        earlier: None,
    };
    let mut snapshot = super::snapshot(primary, &source.target, None, None, &policy, engine)?;
    snapshot.taken_at = header.observed_until.clone();

    let mut limitations = report_limitations(&DerivedFindingScope::Catalog, context.settings_complete());
    let companion_inputs = context.inputs().iter().copied().filter(|&idx| idx > 0).collect();
    let issues = context.issues().to_vec();
    let is_of_indexes = header.dataset == DatasetFields::Indexes && context.indexes_complete();
    super::own::explain_missing(engine.owner(), &source.target, context.left_out(), &mut snapshot.server.missing);
    let provenance = context.apply_primary(&mut snapshot, engine.owner().tables_dataset_proves_statistics_coverage());
    let unread = if is_of_indexes {
        super::index_reads::count_unread(primary, &provenance, earlier, &mut snapshot)?
    } else {
        None
    };
    let contributions = Contributions {
        captured: Some(super::described(source, [])),
        earlier_levels: super::own::earlier_levels(primary, earlier)?,
        ..Contributions::default()
    };
    let report = engine.run_with_contributions(pipeline, snapshot, &contributions)?;
    let report = finish_retained_report(report, AnalysisOrigin::RetainedInput, &mut limitations);
    Ok(RetainedCatalogAnalysis { report, limitations, companion_inputs, issues, provenance, unread })
}
