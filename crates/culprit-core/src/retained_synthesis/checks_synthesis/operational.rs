//! Warehouse synthesis for database-scoped Operational, PlanCacheSummary, Activity, and Cleanup captures.
use super::{Finding, FindingContext, Result};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::{catalogs::CatalogContext, crowds::is_quiet_poll, own::Beside};
use crate::telemetry::TelemetryRecord;
use culprit_evidence::original_projection::finding::{FindingEvidence, FindingLinks, OperationalEvidence};
use culprit_model::resources::OpenTransaction;
use culprit_protocol::{AnalyzedHour, derived_diagnosis::DerivedFindingScope};

pub(super) fn supports(original: &NativeProjection<'_>) -> bool {
    crate::retained_synthesis::collected_evidence::supports_operational(original)
}

pub(super) fn findings(
    selection: &super::SelectedOriginals<'_, TelemetryRecord>,
    catalogs: &CatalogContext,
    meaning: Option<&dyn crate::retained_synthesis::collected_evidence::native_operations::OperationalProjection>,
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
        meaning,
    )?;
    context.hours.extend(analysis.hours.iter().cloned().map(AnalyzedHour::from));
    let cleanup = analysis.report.snapshot.pressure.as_ref().and_then(|pressure| pressure.oldest_transaction.as_ref());
    context.project(
        DerivedFindingScope::Operational,
        &analysis.report,
        &analysis.limitations,
        catalogs.inputs(),
        |finding| {
            let holder = cleanup.filter(|owner| finding.facts.cleanup_holder.as_ref() == Some(&owner.session));
            let links = references(primary, finding, meaning, holder, &analysis.measured)?;
            let text = meaning.map(|projection| projection.representative(primary, finding)).transpose()?.flatten();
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
    native: Option<&dyn crate::retained_synthesis::collected_evidence::native_operations::OperationalProjection>,
    holder: Option<&OpenTransaction>,
    measured: &OperationalEvidence,
) -> Result<FindingLinks> {
    let positions = original.records().iter().enumerate().filter_map(|(position, row)| {
        let record = &row.row().record;
        let matches = record.operational().is_some_and(|point| {
            holder.is_some_and(|owner| point.retained_cleanup_point().is_some_and(|sample| sample.supports(owner)))
                || (matches!(point.body, crate::ObservationBody::OperationalSpace(_))
                    && finding
                        .facts
                        .storage_point
                        .as_ref()
                        .is_some_and(|origin| origin.identifies(&point.source, &point.key)))
        }) || native.is_some_and(|projection| projection.includes(record, finding));
        matches.then_some(position)
    });
    let named = measured.rows_about(&finding.subject.name).chain(measured.rows_about(finding.id.subject_key()));
    measured.references(original, &finding.facts.base, positions.chain(named))
}
