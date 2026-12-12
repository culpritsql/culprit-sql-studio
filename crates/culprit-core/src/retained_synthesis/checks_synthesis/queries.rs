use super::{
    ActivityFrameEvidence, ActivityFrameRow, ActivityObservation, DefinitionPayload, DerivedCaller,
    DerivedDiagnosisDescription, DerivedFinding, DerivedFindingEvaluations, DerivedGuidance, DerivedIncidentQuery,
    DerivedQuery, DerivedQueryIdentity, DiagnosticEvidenceRef, Finding, IncidentDatabaseSelector,
    MAX_DERIVED_REFERENCES, NativePlanIdentity, NativeQueryIdentity, OutputBudget, PayloadUnavailable,
    ResolvedSnapshot, Result, RetainedAccess, TelemetryRecord, capacity, evaluation, finding_rows, invalid,
};
use crate::collected_analysis::CollectedQueryAnalysisResult;
use crate::evidence::NativeProjection;
use crate::telemetry::StatementCounterEvidence as _;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::locate_error;
use std::collections::BTreeSet;

pub(super) struct FindingProjection {
    pub findings: Vec<DerivedFinding>,
    pub evaluations: DerivedFindingEvaluations,
}

pub(super) fn findings(
    original: &dyn OriginalProjection<NativeProjection>,
    description: &DerivedDiagnosisDescription,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    catalogs: &crate::retained_synthesis::collected_evidence::catalogs::CatalogContext,
    engine: RetainedAccess<'_>,
    budget: &mut OutputBudget,
) -> Result<FindingProjection> {
    let key = original.original().key()?;
    let mut redacted = Vec::new();
    let analyses = crate::retained_synthesis::collected_evidence::analyze_original_for_findings(
        original,
        &key,
        pipeline,
        catalogs,
        engine.roster(),
        &mut |report| {
            let snapshot = ResolvedSnapshot::open(&report.snapshot, engine.roster(), engine.owner())?;
            redacted.push(
                report
                    .findings
                    .iter()
                    .map(|finding| crate::redact::redact_finding_in(finding, &snapshot))
                    .collect::<Result<Vec<_>>>()?,
            );
            Ok(())
        },
    )?;
    let database = original.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
    let mut findings = finding_rows::FindingRows::new();
    let mut evaluations = evaluation::Evaluations::new();
    for (population, analysis) in analyses.iter().enumerate() {
        evaluations.add(analysis, 0, catalogs.inputs(), engine.owner())?;
        for (index, finding) in analysis.findings.iter().enumerate() {
            let refs = finding_references(original, analysis, finding)?;
            let query = finding_query(original, analysis, finding)?;
            let mut derived = DerivedFinding {
                advice_engine: None,
                analysis_id: description.analysis_id.clone(),
                database: database.clone(),
                display: description.display.clone(),
                finding: redacted[population][index].clone(),
                inputs: refs,
                query,
                cause: None,
                guidance: DerivedGuidance::HistoricalRequiresFreshVerification,
            };
            derived.project_links(engine.owner().spec());
            findings.admit_projected(finding, derived, budget)?;
        }
    }
    Ok(FindingProjection { findings: findings.finish(), evaluations: evaluations.finish() })
}
fn finding_query(
    original: &dyn OriginalProjection<NativeProjection>,
    analysis: &CollectedQueryAnalysisResult,
    finding: &Finding,
) -> Result<Option<DerivedQuery>> {
    let ids = finding.queries.iter().map(|query| query.id.as_str()).collect::<BTreeSet<_>>();
    let inputs = analysis.query_inputs.iter().filter(|input| ids.contains(input.query_id.as_str())).collect::<Vec<_>>();
    let [input] = inputs.as_slice() else { return Ok(None) };
    let Some(definition) = crate::retained_synthesis::collected_evidence::original_query(original, &input.references)?
    else {
        return Ok(None);
    };
    let position = original
        .records()
        .iter()
        .position(|row| {
            matches!(&row.row().record,
        TelemetryRecord::QueryDefinition(query) if query.id==definition.id)
        })
        .ok_or_else(|| locate_error!(invalid()))?;
    Ok(Some(DerivedQuery {
        identity: definition.identity.clone(),
        reference: original.reference(position)?,
        sql: definition.sql.clone(),
    }))
}

fn finding_references(
    original: &dyn OriginalProjection<NativeProjection>,
    analysis: &CollectedQueryAnalysisResult,
    finding: &Finding,
) -> Result<Vec<DiagnosticEvidenceRef>> {
    let ids = finding.queries.iter().map(|query| query.id.as_str()).collect::<BTreeSet<_>>();
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let inputs = analysis.query_inputs.iter().filter(|input| ids.contains(input.query_id.as_str())).collect::<Vec<_>>();
    let mut references = Vec::new();
    let mut keys = BTreeSet::new();
    for (position, row) in original.records().iter().enumerate() {
        let Some(key) = row.row().record.measurement_key() else { continue };
        if !inputs.iter().any(|input| input.measurements.iter().any(|measurement| measurement == key)) {
            continue;
        }
        // Unresolved definitions have no record_id. Capture authority remains explicit; no dummy row substitutes.
        if row.row().record_id.is_none() {
            continue;
        }
        let reference = original.reference(position)?;
        if keys.insert(reference.key()?) {
            references.push(reference)
        }
        if references.len() > MAX_DERIVED_REFERENCES {
            return Err(capacity());
        }
    }
    Ok(references)
}

pub fn from_record(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
) -> Result<Option<DerivedIncidentQuery>> {
    let record = original.records().get(position).ok_or_else(|| locate_error!(invalid()))?;
    let reference = original.reference(position)?;
    match &record.row().record {
        TelemetryRecord::Activity(observation) => {
            let rows = original
                .records()
                .iter()
                .filter_map(|row| match &row.row().record {
                    TelemetryRecord::Activity(observation) => Some(ActivityFrameRow { observation, reference: None }),
                    _ => None,
                })
                .collect::<Vec<_>>();
            let frame = ActivityFrameEvidence::new(original.source(), &rows, original.is_read_complete())?;
            if !frame.has_session_generation_authority(&observation.key.session) {
                return Ok(None);
            }
            Ok(Some(DerivedIncidentQuery {
                causal_role: None,
                identity: Some(DerivedQueryIdentity::Activity {
                    actor: observation.key.clone(),
                    statement: observation.statement_identity.clone(),
                }),
                sql: observation.statement.clone(),
                caller: DerivedCaller::from_activity(observation, &reference)?,
                evidence: vec![reference],
            }))
        }
        TelemetryRecord::Operational(crate::Observation {
            key,
            body: crate::ObservationBody::StatementCounters(sample),
            ..
        }) if sample.fits_source_scope(original.source()) && sample.key()? == *key => Ok(Some(DerivedIncidentQuery {
            causal_role: None,
            identity: Some(DerivedQueryIdentity::StatementCounters(sample.identity.clone())),
            sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            caller: None,
            evidence: vec![reference],
        })),
        TelemetryRecord::QueryRuntime(runtime) => {
            let Some(query) = &runtime.key.references.query else { return Ok(None) };
            let native =
                NativeQueryIdentity { query_id: query.native.id.clone(), qualifiers: query.native.qualifiers.clone() };
            let plan = runtime.key.references.plan.as_ref().map(|plan| NativePlanIdentity {
                plan_id: plan.native.id.clone(),
                query: native.clone(),
                qualifiers: plan.native.qualifiers.clone(),
            });
            let definition =
                crate::retained_synthesis::collected_evidence::original_query(original, &runtime.key.references)?;
            let sql = definition
                .map(|definition| definition.sql.clone())
                .unwrap_or(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
            Ok(Some(DerivedIncidentQuery {
                causal_role: None,
                identity: Some(DerivedQueryIdentity::QueryHistory { query: native, plan }),
                sql,
                caller: None,
                evidence: vec![reference],
            }))
        }
        _ => Ok(None),
    }
}

/// The family interpreter must first qualify this exact native request. Its labels remain DB-reported
/// context, and its current statement acquires no allocating, blocking or application-owner role here.
pub(super) fn from_qualified_request(
    request: &ActivityObservation,
    reference: DiagnosticEvidenceRef,
) -> DerivedIncidentQuery {
    DerivedIncidentQuery {
        causal_role: None,
        identity: Some(DerivedQueryIdentity::Activity {
            actor: request.key.clone(),
            statement: request.statement_identity.clone(),
        }),
        sql: request.statement.clone(),
        caller: qualified_caller(request, &reference),
        evidence: vec![reference],
    }
}

pub(super) fn qualified_caller(
    request: &ActivityObservation,
    evidence: &DiagnosticEvidenceRef,
) -> Option<DerivedCaller> {
    (request.client.is_some() || request.session_context.is_some()).then(|| DerivedCaller {
        client: request.client.clone(),
        session_context: request.session_context.clone(),
        evidence: evidence.clone(),
    })
}
