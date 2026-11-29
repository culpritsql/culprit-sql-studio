//! A failed run and its current policy definition keep separate clocks and original row receipts.
use super::*;
use culprit_evidence::original_projection::OriginalProjection;
use test_support::{JobsCase, jobs_evidence};

async fn policy_incident(case: JobsCase, schema: &str, duplicate: bool) -> explanations::Explanation {
    let (mut source, mut records) = jobs_evidence(case);
    let TelemetryRecord::Operational(row) = &mut records[0] else { unreachable!() };
    let OperationalFact::TimescaleJobState(current) = &mut row.fact else { unreachable!() };
    current.procedure = TimescaleJobProcedure { schema: schema.into(), name: "policy_retention".into() };
    row.key = current.key().unwrap();
    if duplicate {
        let mut duplicate = records[0].clone();
        let TelemetryRecord::Operational(row) = &mut duplicate else { unreachable!() };
        let OperationalFact::TimescaleJobState(state) = &mut row.fact else { unreachable!() };
        state.position += 1;
        row.key = state.key().unwrap();
        records.push(duplicate);
        let SourceObservation::Jobs { snapshot, .. } = &mut source.observation else { unreachable!() };
        snapshot.records += 1;
        snapshot.sources.iter_mut().find(|source| source.source == TIMESCALE_JOBS_SOURCE).unwrap().records += 1;
    }
    let fixture =
        ReadOnlyFixture::capture_at(source, records, 300, "2026-11-15T12:00:00Z", "2026-11-15T12:00:02Z").await;
    let warehouse = Warehouse::open(fixture, false).await;
    let capture = hydrate(&warehouse, EvidenceFamily::OperationalSamples).await;
    let original = capture.verified_original().unwrap();
    let work = warehouse.work();
    let references = (0..original.records().len()).map(|i| original.reference(i).unwrap()).collect::<Vec<_>>();
    let rows = references
        .iter()
        .zip(original.records())
        .map(|(reference, row)| DiagnosticOriginalRow { reference, record: &row.row().record })
        .collect::<Vec<_>>();
    let update =
        observe_diagnostic_original(original.source(), original.original(), &rows, None, &[], "2026-11-15T12:10:00Z")
            .unwrap();
    assert_eq!(update.revisions.len(), 1);
    let episode = update.revisions[0].episode.finish_original_observation_planning().unwrap();
    let originals: &[&dyn OriginalProjection] = &[&original];
    let catalog = explanations::timescale::PolicyCatalog::new(originals);
    let result = explanations::for_episode(originals, &episode, &catalog).unwrap();
    for evidence in &result.context_evidence {
        let reference = evidence.reference.as_ref().unwrap();
        let (resolved, position) = incidents::resolve(originals, reference).unwrap().unwrap();
        assert!(matches!(&resolved.records()[position].row().record,
            TelemetryRecord::Operational(row) if matches!(row.fact,OperationalFact::TimescaleJobState(_))));
    }
    assert_eq!(warehouse.work(), work);
    result
}

#[tokio::test]
async fn retained_history_labels_and_verified_current_policies_keep_their_own_provenance() {
    let explanation = policy_incident(JobsCase::Failed, "_timescaledb_functions", false).await;
    let detail = explanation.mechanism.unwrap();
    assert!(detail.contains("reported_schema.reported_procedure"));
    assert!(detail.contains("may come from the current job definition"));
    assert!(detail.contains("_timescaledb_functions.policy_retention"));
    assert!(explanation.action.unwrap().contains("retention cutoff"));
    assert_eq!(explanation.context_evidence.len(), 1);
}

#[tokio::test]
async fn custom_names_and_partial_or_ambiguous_current_definitions_never_select_historical_policy_advice() {
    for (case, schema, duplicate, current) in [
        (JobsCase::Failed, "user_schema", false, true),
        (JobsCase::Limited, "_timescaledb_functions", false, false),
        (JobsCase::Failed, "_timescaledb_functions", true, false),
    ] {
        let explanation = policy_incident(case, schema, duplicate).await;
        assert!(!explanation.action.unwrap().contains("retention cutoff"));
        assert_eq!(explanation.context_evidence.len(), usize::from(current));
    }
}
