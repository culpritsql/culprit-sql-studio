//! Whole compatible native intervals become one real workload through the existing preparation/rules owner.
//! Incompatible/unknown generations, overlapping intervals and ambiguous revisions never become one total.

use super::{
    AnalysisPolicy, EvidenceCapture, PreparedPopulation, Result, RetainedAccess, Roster, catalogs, finish_population,
    history, invalid, output_size_error, validation,
};
use crate::evidence::NativeProjection;
use crate::{CollectedQueryWindowAnalysis, CollectedWindowComparison, CollectedWindowSection};
use culprit_evidence::original_projection::{
    OriginalProjection,
    window::{
        WindowRequest,
        identity::{RULES_VERSION, SectionIdentity, catalog_input},
        sections::{PopulationWindows, WindowPart},
    },
};
use culprit_model::locate_error;
use culprit_protocol::{CollectedWindowGap, MAX_DERIVED_OUTPUT_BYTES, PublishedResourceWindow};
use std::sync::Arc;
mod comparison;
mod merge;
mod selection;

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
    let window = request.requested();
    let selection = request.select(originals, selection::native_interval, check)?;
    let mut output = CollectedQueryWindowAnalysis {
        rules_version: RULES_VERSION.into(),
        requested: window.clone(),
        sections: vec![],
        superseded: selection.superseded,
        gaps: selection.gaps,
    };
    for original in originals {
        check()?;
        roster.require(&original.source().target.engine())?;
    }
    let mut populations = PopulationWindows::default();
    for index in selection.selected {
        check()?;
        let original = originals[index];
        let engine = RetainedAccess::resolve(roster, original.source().target.engine())?;
        let catalog = Arc::new(catalogs::CatalogContext::from_originals_with(original, originals, engine)?);
        let catalog_inputs = catalog
            .inputs()
            .iter()
            .map(|index| catalog_input(originals[usize::from(*index)]))
            .collect::<Result<Vec<_>>>()?;
        let definitions = validation::Definitions::new(original)?;
        let native = history::index(original, None)?;
        for rows in native.populations() {
            let prepared = history::prepare(original, &definitions, rows, engine)?;
            populations.include(
                original,
                native.source(),
                prepared,
                &catalog_inputs,
                catalog.clone(),
                &mut output.gaps,
            )?;
        }
    }
    for parts in populations.groups() {
        for chain in Part::chains(parts, selection::available_definition, &mut output.gaps) {
            check()?;
            let section = section(chain, pipeline, roster, window, &mut output.gaps, check)?;
            output.sections.push(section);
        }
    }
    if output.sections.is_empty() {
        output.gaps.push(CollectedWindowGap::NoNativeIntervals);
    }
    check()?;
    culprit_model::plan::json_size(&output, MAX_DERIVED_OUTPUT_BYTES).map_err(output_size_error)?;
    Ok(output)
}
type Part<'a> = WindowPart<'a, NativeProjection, crate::Workload, Arc<catalogs::CatalogContext>>;

fn section(
    parts: Vec<Part<'_>>,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    requested: &PublishedResourceWindow,
    gaps: &mut Vec<CollectedWindowGap>,
    check: &dyn Fn() -> Result<()>,
) -> Result<CollectedWindowSection> {
    let first = parts.first().ok_or_else(|| locate_error!(invalid()))?;
    let original = first.original;
    let inputs = parts.iter().map(|part| part.input.clone()).collect::<Vec<_>>();
    let catalog_inputs = first.catalog_inputs.clone();
    let identity = SectionIdentity::from_inputs(first.prepared.population.clone(), &inputs, &catalog_inputs)?;
    let native_scope_qualified = first.source.qualifies_population(&identity.population);
    let catalog = first.catalog.clone();
    let engine = RetainedAccess::resolve(roster, original.source().target.engine())?;
    let (prepared, comparison) = comparison::prepare(parts, &identity.observed, engine, check)?;
    let policy = AnalysisPolicy {
        analysis_key: &identity.analysis_key,
        pipeline,
        origin: culprit_model::analysis_provenance::AnalysisOrigin::ArchivedTelemetry,
        catalogs: catalog.as_ref(),
    };
    let database = original.source().target.database().ok_or_else(|| locate_error!(invalid()))?;
    let analysis = finish_population(original, database, prepared, &policy, engine, &mut |_| Ok(()))?;
    check()?;
    let analysis_id = identity.analysis_id(analysis.provenance.as_ref(), &comparison.rules_version, requested, gaps)?;
    Ok(CollectedWindowSection {
        analysis_id,
        scope_id: identity.scope_id,
        native_scope_qualified,
        population: identity.population,
        observed: identity.observed,
        inputs,
        catalog_inputs,
        context_issues: catalog.issues().to_vec(),
        analysis,
        comparison,
    })
}
