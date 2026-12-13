use super::{
    ActivityFrameEvidence, ActivityFrameRow, ActivityObservation, DerivedCaller, DerivedFinding, DerivedIncidentQuery,
    DerivedQueryIdentity, FindingContext, ResolvedSnapshot, Result, TelemetryRecord, finding_rows, invalid,
};
use crate::evidence::{NativeProjection, NativeRange};
use crate::telemetry::StatementCounterEvidence as _;
use culprit_evidence::original_projection::{
    OriginalProjection,
    finding::FindingEvidence,
    references::{reference_at, verified_range},
    window::history::index::HistoryInput,
};
use culprit_model::locate_error;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_protocol::{DiagnosticEvidenceRef, IncidentDatabaseSelector};

pub(super) fn findings(
    selection: &super::SelectedOriginals<'_, NativeProjection>,
    catalogs: &crate::retained_synthesis::collected_evidence::catalogs::CatalogContext,
    context: &mut FindingContext<'_>,
) -> Result<Vec<DerivedFinding>> {
    let original = selection.primary();
    let key = original.original().key()?;
    let mut redacted = Vec::new();
    let history = HistoryInput::<NativeRange>::require(original)?.index(None)?;
    let analyses = crate::retained_synthesis::collected_evidence::analyze_history(
        &history,
        &key,
        context.pipeline,
        catalogs,
        context.engine.roster(),
        &mut |report| {
            let snapshot = ResolvedSnapshot::open(&report.snapshot, context.engine.roster(), context.engine.owner())?;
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
    if analyses.len() != redacted.len() {
        return Err(locate_error!(invalid()));
    }
    for (analysis, words) in analyses.iter().zip(redacted) {
        context.assess_query_history(analysis, catalogs.inputs())?;
        if analysis.findings.len() != words.len() {
            return Err(locate_error!(invalid()));
        }
        for (finding, redacted) in analysis.findings.iter().zip(words) {
            let FindingEvidence { query, inputs } =
                history.finding(&analysis.population, &analysis.query_inputs, &finding.queries)?;
            let inputs = catalogs.provenance.complete_inputs(selection.all(), &finding.facts.catalog_refs, inputs)?;
            let mut derived = context.finding(database.clone(), redacted, inputs, query);
            derived.project_links(context.engine.owner().spec());
            findings.admit_projected(finding, derived, context.budget)?;
        }
    }
    Ok(findings.finish())
}

/// A diagnostic receipt proves one payload. Only the original stream proves that
/// waiter and owner came from distinct, in-range positions of the same capture.
pub(super) fn activity_rows(original: &dyn OriginalProjection<NativeProjection>) -> Result<Vec<ActivityFrameRow<'_>>> {
    let snapshot = original.source().observation.activity().ok_or_else(|| locate_error!(invalid()))?;
    if original.captured_rows(culprit_protocol::TelemetryStream::ActivityObservations) != Some(snapshot.observations) {
        return Err(locate_error!(invalid()));
    }
    verified_range::<NativeRange>(original)?;
    original
        .records()
        .iter()
        .map(|record| {
            let TelemetryRecord::Activity(observation) = &record.row().record else {
                return Err(locate_error!(invalid()));
            };
            Ok(ActivityFrameRow { observation, reference: None })
        })
        .collect()
}

pub fn from_record(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
) -> Result<Option<DerivedIncidentQuery>> {
    let record = original.records().get(position).ok_or_else(|| locate_error!(invalid()))?;
    match &record.row().record {
        TelemetryRecord::Activity(observation) => {
            let reference = reference_at(original, position)?;
            let rows = activity_rows(original)?;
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
            evidence: vec![reference_at(original, position)?],
        })),
        TelemetryRecord::QueryRuntime(_) => {
            let history = HistoryInput::<NativeRange>::require(original)?.index(None)?;
            Ok(history.incident_statement(position)?.map(|statement| DerivedIncidentQuery {
                causal_role: None,
                identity: Some(DerivedQueryIdentity::QueryHistory { query: statement.query, plan: statement.plan }),
                sql: statement.sql,
                caller: None,
                evidence: statement.evidence,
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
    from_qualified_statement(request, request.statement.clone(), reference)
}

pub(super) fn from_qualified_statement(
    request: &ActivityObservation,
    sql: culprit_model::plan::DefinitionPayload,
    reference: DiagnosticEvidenceRef,
) -> DerivedIncidentQuery {
    DerivedIncidentQuery {
        causal_role: None,
        identity: Some(DerivedQueryIdentity::Activity {
            actor: request.key.clone(),
            statement: request.statement_identity.clone(),
        }),
        sql,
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

#[cfg(test)]
mod tests {
    use super::{HistoryInput, NativeRange};
    use crate::retained_synthesis::collected_evidence::analyze_in;
    use crate::test_support::captures::{self, ReadOnlyFixture};
    use culprit_evidence::analytical::evidence::EvidenceFamily;
    use culprit_model::finding::QueryRef;

    #[tokio::test]
    async fn a_history_incident_links_its_measurement_and_only_the_definition_that_supplied_its_statement() {
        use super::{DefinitionPayload, PayloadUnavailable, TelemetryRecord, from_record};
        use culprit_evidence::analytical::evidence::EvidenceReadBudget;
        use culprit_evidence::original_projection::OriginalProjection;

        let (source, rows) = captures::orders_history();
        let fixture =
            ReadOnlyFixture::capture_at(source, rows, 490, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z").await;
        let capture = fixture
            .read_selected(
                &[EvidenceFamily::QueryRuntime, EvidenceFamily::QueryDefinitions, EvidenceFamily::PlanDefinitions],
                EvidenceReadBudget::default(),
            )
            .await;
        let original = capture.verified_original().unwrap();
        let runtime = original
            .records()
            .iter()
            .position(|row| matches!(row.row().record, TelemetryRecord::QueryRuntime(_)))
            .unwrap();
        let (definition, sql) = original
            .records()
            .iter()
            .enumerate()
            .find_map(|(position, row)| {
                let TelemetryRecord::QueryDefinition(definition) = &row.row().record else { return None };
                Some((position, &definition.sql))
            })
            .unwrap();
        let query = from_record(&original, runtime).unwrap().unwrap();
        assert!(query.sql.is_available());
        assert_eq!(&query.sql, sql);
        assert!(query.is_valid());
        let measurement = original.reference(runtime).unwrap();
        assert_eq!(query.evidence, vec![measurement.clone(), original.reference(definition).unwrap()]);

        let mut missing = query.clone();
        missing.evidence.pop();
        assert!(!missing.is_valid());
        let mut crossed = query.clone();
        crossed.evidence[1].manifest_sha256 = culprit_model::plan::digest(b"foreign manifest");
        assert!(!crossed.is_valid());
        let mut reversed = query.clone();
        reversed.evidence.reverse();
        assert!(!reversed.is_valid());

        let partial = fixture.read_selected(&[EvidenceFamily::QueryRuntime], EvidenceReadBudget::default()).await;
        let original = partial.verified_original().unwrap();
        let unlinked = from_record(&original, 0).unwrap().unwrap();
        assert!(unlinked.is_valid());
        assert_eq!(unlinked.evidence, vec![measurement]);
        assert_eq!(unlinked.sql, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    }

    #[tokio::test]
    async fn one_resolved_query_does_not_establish_a_single_origin_for_a_multi_query_finding() {
        let (source, rows) = captures::orders_history();
        let capture = ReadOnlyFixture::capture_selected(
            source,
            rows,
            470,
            "2020-01-01T12:00:00Z",
            &[
                EvidenceFamily::QueryDefinitions,
                EvidenceFamily::PlanDefinitions,
                EvidenceFamily::QueryRuntime,
                EvidenceFamily::QueryWaits,
            ],
        )
        .await;
        let original = capture.verified_original().unwrap();
        let pipeline = crate::analysis::Pipeline::builtin();
        let analyses = analyze_in(&capture, None, &pipeline, &culprit_portable_roster::builtin_roster()).unwrap();
        let analysis = &analyses.analyses[0];
        let query = &analysis.query_inputs[0];
        let (_, row) = captures::finding();
        let mut finding = row.finding;
        let link = |id: &str| QueryRef { id: id.into(), plan_node: None, note: None };
        finding.queries = vec![link(&query.query_id)];
        let history = HistoryInput::<NativeRange>::require(&original).unwrap().index(None).unwrap();
        let known = history.finding(&analysis.population, &analysis.query_inputs, &finding.queries).unwrap();
        assert_eq!(known.query.unwrap().identity.query_id, query.references.query.as_ref().unwrap().native.id);
        assert!(!known.inputs.is_empty());
        let mut substituted = analysis.query_inputs.clone();
        substituted[0].measurements[0].native.id = "unrecorded-fragment".into();
        assert!(history.finding(&analysis.population, &substituted, &finding.queries).is_err());
        let mut rekeyed = analysis.query_inputs.clone();
        rekeyed[0].query_id = "another-query".into();
        assert!(history.finding(&analysis.population, &rekeyed, &[link("another-query")]).is_err());
        finding.queries.push(link("absent-from-this-population"));
        let mixed = history.finding(&analysis.population, &analysis.query_inputs, &finding.queries).unwrap();
        assert_eq!(mixed.inputs, known.inputs);
        assert!(mixed.query.is_none());
    }
}
