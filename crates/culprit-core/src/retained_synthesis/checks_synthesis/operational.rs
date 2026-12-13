//! Warehouse synthesis for database-scoped Operational, PlanCacheSummary, and Cleanup captures.
use crate::evidence::NativeProjection;
use crate::source_id;
use culprit_model::{finding::FindingCause, resources::OpenTransaction};
mod mssql;
use super::{DerivedFinding, Finding, FindingContext, Result, TelemetryRecord, finding_rows};
use crate::retained_synthesis::collected_evidence::catalogs::CatalogContext;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_protocol::{
    DiagnosticEvidenceRef, IncidentDatabaseSelector,
    derived_diagnosis::{DerivedFindingScope, MAX_DERIVED_REFERENCES},
};

pub(super) fn supports(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    crate::retained_synthesis::collected_evidence::supports_operational(original)
}

pub(super) fn findings(
    primary: &dyn OriginalProjection<NativeProjection>,
    catalogs: &CatalogContext,
    meaning: Option<&dyn crate::retained_synthesis::collected_evidence::native_operations::OperationalProjection>,
    context: &mut FindingContext<'_>,
) -> Result<Vec<DerivedFinding>> {
    let analysis = crate::retained_synthesis::collected_evidence::analyze_operational_original_registered(
        primary,
        catalogs,
        context.pipeline,
        context.engine.roster(),
        context.engine.owner(),
        meaning,
    )?;
    context.assess_report(
        DerivedFindingScope::Operational,
        &analysis.report,
        &analysis.limitations,
        catalogs.inputs(),
    )?;
    let database = primary.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
    let cleanup = analysis.report.snapshot.pressure.as_ref().and_then(|pressure| pressure.oldest_transaction.as_ref());
    let mut findings = finding_rows::FindingRows::new();
    for finding in &analysis.report.findings {
        let holder = cleanup.filter(|owner| finding.facts.cleanup_holder.as_ref() == Some(&owner.session));
        let inputs = references(primary, finding, meaning, holder)?;
        let query = meaning.map(|projection| projection.representative(primary, finding)).transpose()?.flatten();
        let derived = context.finding(database.clone(), finding.clone(), inputs, query);
        findings.admit_from_snapshot(finding, derived, &analysis.report.snapshot, context.engine, context.budget)?;
    }
    Ok(findings.finish())
}

fn references(
    original: &dyn OriginalProjection<NativeProjection>,
    finding: &Finding,
    native: Option<&dyn crate::retained_synthesis::collected_evidence::native_operations::OperationalProjection>,
    holder: Option<&OpenTransaction>,
) -> Result<Vec<DiagnosticEvidenceRef>> {
    let mut refs = Vec::new();
    for (position, row) in original.records().iter().enumerate() {
        let matches = match (&row.row().record, finding.check.as_str()) {
            (TelemetryRecord::Operational(obs), _)
                if holder.is_some_and(|owner| obs.supports_retained_cleanup(owner)) =>
            {
                true
            }
            (TelemetryRecord::Operational(obs), _)
                if finding
                    .facts
                    .storage_point
                    .as_ref()
                    .is_some_and(|origin| origin.identifies(&obs.source, &obs.key)) =>
            {
                matches!(obs.body, crate::ObservationBody::OperationalSpace(_))
            }
            (TelemetryRecord::Operational(obs), _) if finding.facts.cause == Some(FindingCause::PlanCache) => {
                obs.source == source_id::PLAN_CACHE_USE
                    && matches!(&obs.body, crate::ObservationBody::CounterSample(sample) if culprit_mssql::plan_cache::summary::supports_advice(sample))
            }
            (TelemetryRecord::Operational(obs), check) if obs.body.supports_retained_finding(check) => true,
            (TelemetryRecord::Operational(obs), "sequence-capacity") => {
                obs.source == source_id::SEQUENCE_CAPACITY
                    || matches!(&obs.body, crate::ObservationBody::CatalogCounters(c)
                        if matches!(c.catalog.object_type.as_str(), "sequence" | "auto-increment"))
            }
            (TelemetryRecord::Operational(obs), "operational-errors") => {
                matches!(obs.body, crate::ObservationBody::CounterSample(_))
            }
            (TelemetryRecord::WaitCounter(obs), _)
                if finding.facts.cause == Some(FindingCause::SynchronousStatisticsRefresh) =>
            {
                culprit_mssql::activity::waits::supports_synchronous_refresh(obs)
            }
            (TelemetryRecord::Deadlock(_), "deadlocks") => true,
            _ => native.is_some_and(|projection| projection.includes(&row.row().record, finding)),
        };
        if matches {
            refs.push(original.reference(position)?);
            if refs.len() >= MAX_DERIVED_REFERENCES {
                break;
            }
        }
    }
    Ok(refs)
}
