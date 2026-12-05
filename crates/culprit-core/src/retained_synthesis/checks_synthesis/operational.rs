//! Warehouse synthesis for database-scoped Operational, PlanCacheSummary, and Cleanup captures.
use crate::evidence::NativeProjection;
use crate::source_id;
mod mssql;
use super::*;
use crate::retained_synthesis::collected_evidence::catalogs::CatalogContext;
use culprit_evidence::original_projection::OriginalProjection;

pub(super) fn supports(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    crate::retained_synthesis::collected_evidence::supports_operational(original)
}

pub(super) fn findings(
    primary: &dyn OriginalProjection<NativeProjection>,
    description: &DerivedDiagnosisDescription,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    catalogs: &CatalogContext,
    engine: RetainedAccess<'_>,
    budget: &mut OutputBudget,
    meaning: Option<&dyn crate::retained_synthesis::collected_evidence::native_operations::OperationalProjection>,
) -> Result<queries::FindingProjection> {
    let analysis = match engine {
        RetainedAccess::Admitted { roster, owner } => {
            crate::retained_synthesis::collected_evidence::analyze_operational_original_registered(
                primary, catalogs, pipeline, roster, owner, meaning,
            )?
        }
    };
    let mut evaluations = evaluation::Evaluations::new();
    evaluations.add_operational(&analysis, 0, catalogs.inputs(), engine.admitted_owner()?)?;
    let database = primary.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
    let recorded = meaning
        .is_none()
        .then(|| crate::retained_synthesis::collected_evidence::native_operations::for_source(primary.source()))
        .flatten();
    let native = meaning.or(recorded.as_ref().map(|projection| {
        projection as &dyn crate::retained_synthesis::collected_evidence::native_operations::OperationalProjection
    }));
    let mut findings = finding_rows::FindingRows::new();
    for finding in &analysis.report.findings {
        let inputs = references(primary, finding, native)?;
        let derived = DerivedFinding {
            analysis_id: description.analysis_id.clone(),
            database: database.clone(),
            display: description.display.clone(),
            finding: finding.clone(),
            inputs,
            query: native.map(|projection| projection.representative(primary, finding)).transpose()?.flatten(),
            cause: None,
            guidance: DerivedGuidance::HistoricalRequiresFreshVerification,
        };
        findings.admit_from_snapshot(finding, derived, &analysis.report.snapshot, engine, budget)?;
    }
    Ok(queries::FindingProjection { findings: findings.finish(), evaluations: evaluations.finish() })
}

fn references(
    original: &dyn OriginalProjection<NativeProjection>,
    finding: &Finding,
    native: Option<&dyn crate::retained_synthesis::collected_evidence::native_operations::OperationalProjection>,
) -> Result<Vec<DiagnosticEvidenceRef>> {
    let mut refs = Vec::new();
    for (position, row) in original.records().iter().enumerate() {
        let matches = match (&row.row().record, finding.check.as_str()) {
            (TelemetryRecord::Operational(obs), "storage-capacity" | "log-reuse-blocked") => {
                matches!(obs.body, crate::ObservationBody::OperationalSpace(_))
            }
            (TelemetryRecord::Operational(obs), "query-family") => obs.source == source_id::PLAN_CACHE_USE,
            (TelemetryRecord::Operational(obs), check) if obs.body.supports_retained_finding(check) => true,
            (TelemetryRecord::Operational(obs), "sequence-capacity") => {
                obs.source == source_id::SEQUENCE_CAPACITY
                    || matches!(&obs.body, crate::ObservationBody::CatalogCounters(c)
                        if matches!(c.catalog.object_type.as_str(), "sequence" | "auto-increment"))
            }
            (TelemetryRecord::Operational(obs), "operational-errors") => {
                matches!(obs.body, crate::ObservationBody::CounterSample(_))
            }
            (TelemetryRecord::WaitCounter(obs), "sync-stats-refresh") => {
                obs.wait_type == "WAIT_ON_SYNC_STATISTICS_REFRESH"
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
