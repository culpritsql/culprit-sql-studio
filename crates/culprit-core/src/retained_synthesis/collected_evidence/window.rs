//! Whole compatible native intervals become one real workload through the existing preparation/rules owner.
//! Incompatible/unknown generations, overlapping intervals and ambiguous revisions never become one total.

use super::{AnalysisPolicy, EvidenceCapture, Result, RetainedAccess, Roster, catalogs, finish_population};
use crate::CollectedQueryWindowAnalysis;
use crate::evidence::{NativeProjection, NativeRange};
use culprit_evidence::original_projection::{
    OriginalProjection,
    window::{WindowCatalog, WindowRequest, identity::catalog_input},
};
use culprit_protocol::PublishedResourceWindow;

/// No source or archive I/O. The caller authenticates every capture using its one cumulative EvidenceSession.
/// This entry point never constructs a native capture/header or repairs a missing native identity.
pub fn analyze_window_with_in(
    captures: &[&EvidenceCapture],
    window: &PublishedResourceWindow,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    check: &dyn Fn() -> Result<()>,
) -> Result<CollectedQueryWindowAnalysis> {
    let request = WindowRequest::admit(
        window,
        captures.iter().map(|capture| (capture.source(), capture.records().iter().map(|record| record.row()))),
        check,
    )?;
    for capture in captures {
        check()?;
        if capture.source().query_history().is_some() {
            culprit_evidence::original_projection::references::validate_capture(capture)?;
        }
    }
    let originals = captures.iter().map(|capture| capture.verified_original()).collect::<Result<Vec<_>>>()?;
    let borrowed =
        originals.iter().map(|original| original as &dyn OriginalProjection<NativeProjection>).collect::<Vec<_>>();
    analyze_admitted(&borrowed, request, pipeline, roster, check)
}

pub fn analyze_originals(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    window: &PublishedResourceWindow,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    check: &dyn Fn() -> Result<()>,
) -> Result<CollectedQueryWindowAnalysis> {
    let request = WindowRequest::admit(
        window,
        originals.iter().map(|original| (original.source(), original.records().iter().map(|record| record.row()))),
        check,
    )?;
    analyze_admitted(originals, request, pipeline, roster, check)
}

fn analyze_admitted(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    request: WindowRequest<'_>,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    check: &dyn Fn() -> Result<()>,
) -> Result<CollectedQueryWindowAnalysis> {
    check()?;
    let selection = request.select::<NativeRange>(originals, check)?;
    for original in originals {
        check()?;
        roster.require(&original.source().target.engine())?;
    }
    selection.analyze(
        check,
        |original| {
            let engine = RetainedAccess::resolve(roster, original.source().target.engine())?;
            let context = catalogs::CatalogContext::from_originals_with(original, originals, engine)?;
            let inputs = context
                .inputs()
                .iter()
                .map(|index| {
                    let original = originals.get(usize::from(*index)).ok_or_else(super::invalid)?;
                    catalog_input(*original)
                })
                .collect::<Result<_>>()?;
            Ok(WindowCatalog { engine: engine.owner(), context, inputs })
        },
        RetainedAccess::plan_parser(roster),
        |history, catalogs, analysis_key, prepared| {
            let engine = RetainedAccess::resolve(roster, history.database().engine.clone())?;
            let policy = AnalysisPolicy {
                analysis_key,
                pipeline,
                origin: culprit_model::analysis_provenance::AnalysisOrigin::ArchivedTelemetry,
                catalogs,
            };
            let analysis =
                finish_population(history.original(), history.database(), prepared, &policy, engine, &mut |_| Ok(()))?;
            Ok((analysis, catalogs.issues().to_vec()))
        },
    )
}
