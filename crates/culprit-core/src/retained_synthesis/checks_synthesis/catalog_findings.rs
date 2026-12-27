//! Warehouse synthesis for standalone database catalog, index, constraint, sequence, and statistics captures.
use super::{FindingContext, Result};
use crate::evidence::NativeProjection;
use culprit_evidence::original_projection::finding::FindingEvidence;
use culprit_protocol::{AnalyzedHour, derived_diagnosis::DerivedFindingScope};

pub(super) fn project(
    originals: &[&NativeProjection<'_>],
    analysis: crate::retained_synthesis::collected_evidence::RetainedCatalogAnalysis,
    context: &mut FindingContext<'_>,
) -> Result<()> {
    context.hours.extend(analysis.unread.clone().map(AnalyzedHour::from));
    context.project(
        DerivedFindingScope::Catalog,
        &analysis.report,
        &analysis.limitations,
        &analysis.companion_inputs,
        |finding| {
            let links = analysis.provenance.references(originals, &finding.facts.catalog_refs)?;
            Ok(FindingEvidence::of_rows(links))
        },
    )
}
