//! Verify the failed step's original warehouse receipt through incident synthesis.

use super::*;
use culprit_core::evidence::NativeProjection;
use culprit_evidence::original_projection::references::ReferenceIndex;
use culprit_mssql::agent_jobs::HISTORY as MSSQL_AGENT_HISTORY_SOURCE;

#[tokio::test]
async fn failed_agent_summary_cites_the_recorded_step_without_reopening_the_database() {
    let (mut source, mut records) = crate::capture_fixtures::mssql_agent_jobs::mssql_agent_jobs_evidence(
        crate::capture_fixtures::mssql_agent_jobs::MssqlAgentJobsCase::Failed,
    );
    let mut summary = None;
    for record in &mut records {
        let TelemetryRecord::Operational(row) = record else { continue };
        if let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlAgentHistory(step),
        )) = &mut row.body
        {
            let mut run = step.clone();
            run.step_id = "0".into();
            run.stored_step_name = None;
            step.instance_id = "2147483646".into();
            run.record_before = Some(step.instance_id.clone());
            row.key = step.key().unwrap();
            summary = Some(TelemetryRecord::Operational(culprit_core::Observation::sample(
                MSSQL_AGENT_HISTORY_SOURCE,
                run.key().unwrap(),
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlAgentHistory(run),
                )),
            )));
        }
    }
    records.push(summary.unwrap());
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::MssqlAgentJobsScope { .. })),
    } = &mut source.observation
    else {
        unreachable!()
    };
    snapshot.records += 1;
    snapshot.sources.iter_mut().find(|s| s.source == MSSQL_AGENT_HISTORY_SOURCE).unwrap().records += 1;
    let fixture =
        ReadOnlyFixture::capture_at(source, records, 300, "2026-11-15T12:00:00Z", "2026-11-15T12:00:02Z").await;
    let warehouse = Warehouse::open(fixture, false).await;
    let capture = hydrate(&warehouse, EvidenceFamily::OperationalSamples).await;
    let original = capture.verified_original().unwrap();
    let work = warehouse.work();
    let references = (0..original.records().len()).map(|p| original.reference(p).unwrap()).collect::<Vec<_>>();
    let rows = original
        .records()
        .iter()
        .zip(&references)
        .map(|(row, reference)| DiagnosticOriginalRow { record: &row.row().record, reference })
        .collect::<Vec<_>>();
    let update = observe_diagnostic_original(
        original.source(),
        &references[0].capture_ref(),
        &rows,
        None,
        &[],
        "2026-11-15T12:10:00Z",
    )
    .unwrap();
    assert_eq!(update.revisions.len(), 1);
    let episode = update.revisions[0].episode.finish_original_observation_planning().unwrap();
    let originals: &[&NativeProjection<'_>] = &[&original];
    let result = explanations::IncidentExplanations::new(originals)
        .for_episode_in(&episode, crate::fixture_admission::fixture_roster())
        .unwrap()
        .explanation;
    assert!(result.claimed().contains("Original recorded step"));
    let [receipt] = result.context_evidence.as_slice() else { panic!("expected a single failed step") };
    assert_eq!(receipt.capture, receipt.reference.as_ref().unwrap().capture_ref());
    let (owner, p) = ReferenceIndex::new(originals).resolve(receipt.reference.as_ref().unwrap()).unwrap().unwrap();
    assert!(
        matches!(&owner.records()[p].row().record,TelemetryRecord::Operational(row) if matches!(&row.body,culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::MssqlAgentHistory(h))) if h.instance_id=="2147483646"))
    );
    assert_eq!(warehouse.work(), work);
}
