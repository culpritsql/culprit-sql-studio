//! Warehouse synthesis for standalone database catalog, index, constraint, sequence, and statistics captures.
use super::{FindingContext, Result};
use crate::evidence::NativeProjection;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_evidence::original_projection::finding::FindingEvidence;
use culprit_protocol::derived_diagnosis::DerivedFindingScope;

pub(super) fn project(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    analysis: crate::retained_synthesis::collected_evidence::RetainedCatalogAnalysis,
    context: &mut FindingContext<'_>,
) -> Result<()> {
    context.project(
        DerivedFindingScope::Catalog,
        &analysis.report,
        &analysis.limitations,
        &analysis.companion_inputs,
        |finding| {
            Ok(FindingEvidence {
                inputs: analysis.provenance.references(originals, &finding.facts.catalog_refs)?,
                query: None,
            })
        },
    )
}
