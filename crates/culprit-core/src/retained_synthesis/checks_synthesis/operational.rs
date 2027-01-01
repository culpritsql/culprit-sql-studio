//! Warehouse synthesis for database-scoped Operational, PlanCacheSummary, Activity, and Cleanup captures.
use super::{Finding, FindingContext, Result};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::{catalogs::CatalogContext, crowds::is_quiet_poll, own::Beside};
use crate::telemetry::TelemetryRecord;
use culprit_evidence::original_projection::finding::{FindingEvidence, FindingLinks, OperationalEvidence};
use culprit_model::resources::OpenTransaction;
use culprit_protocol::derived_diagnosis::DerivedFindingScope;

pub(super) fn supports(original: &NativeProjection<'_>) -> bool {
    crate::retained_synthesis::collected_evidence::supports_operational(original)
}

pub(super) fn findings(
    selection: &super::SelectedOriginals<'_, TelemetryRecord>,
    catalogs: &CatalogContext,
    context: &mut FindingContext<'_>,
) -> Result<()> {
    let primary = selection.primary();
    if is_quiet_poll(primary)? {
        context.evaluated = true;
        return Ok(());
    }
    let analysis = crate::retained_synthesis::collected_evidence::analyze_operational_original_registered(
        primary,
        Beside::select(selection, context.earlier)?,
        catalogs,
        context.pipeline,
        context.engine.roster(),
        context.engine.owner(),
    )?;
    context.hours.extend(analysis.hours.iter().cloned());
    context.storage_users = analysis.storage_users;
    let cleanup = analysis.report.snapshot.pressure.as_ref().and_then(|pressure| pressure.oldest_transaction.as_ref());
    context.project(
        DerivedFindingScope::Operational,
        &analysis.report,
        &analysis.limitations,
        catalogs.inputs(),
        |finding| {
            let holder = cleanup.filter(|owner| finding.facts.cleanup_holder.as_ref() == Some(&owner.session));
            let links = references(primary, finding, holder, &analysis.measured)?;
            let text = analysis.measured.text_of(primary, &finding.queries)?;
            let found = FindingEvidence::of_rows(links);
            let links =
                catalogs.provenance.complete_links(selection.all(), &finding.facts.catalog_refs, found.links)?;
            Ok(FindingEvidence { text, links, ..found })
        },
    )
}

fn references(
    original: &NativeProjection<'_>,
    finding: &Finding,
    holder: Option<&OpenTransaction>,
    measured: &OperationalEvidence,
) -> Result<FindingLinks> {
    let positions = original.records().iter().enumerate().filter_map(|(position, row)| {
        let record = &row.row().record;
        let matches = record.operational().is_some_and(|point| {
            holder.is_some_and(|owner| {
                crate::engines::cleanup::CleanupEngine::of(&original.source().target.engine())
                    .is_some_and(|cleanup| (cleanup.supports_holder)(point, owner))
            })
                // A capture never holds two rows with the same source and key.
                || finding
                    .facts
                    .storage_point
                    .as_ref()
                    .is_some_and(|origin| origin.identifies(&point.source, &point.key))
        });
        matches.then_some(position)
    });
    let named = measured.rows_about(&finding.subject.name).chain(measured.rows_about(finding.id.subject_key()));
    let judged = measured.rows_judged_by(finding.check.as_str());
    measured.references(original, &finding.facts.base, positions.chain(named).chain(judged))
}
