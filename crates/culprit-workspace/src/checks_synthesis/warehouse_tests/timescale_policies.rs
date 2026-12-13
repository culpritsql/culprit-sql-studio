//! A failed run and its current policy definition keep separate clocks and original row receipts.

use super::*;
use crate::capture_fixtures::jobs::{JobsCase, jobs_evidence};
use culprit_core::evidence::NativeProjection;
use culprit_evidence::original_projection::{OriginalProjection, references::ReferenceIndex};
use culprit_postgres_knowledge::timescale::jobs::evidence::{TIMESCALE_JOBS_SOURCE, TimescaleJobProcedure};

async fn policy_incident(case: JobsCase, schema: &str, duplicate: bool) -> explanations::Explanation {
    let (mut source, mut records) = jobs_evidence(case);
    let TelemetryRecord::Operational(row) = &mut records[0] else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
        culprit_core::facts::PostgresFact::TimescaleJobState(current),
    )) = &mut row.body
    else {
        unreachable!()
    };
    current.procedure = TimescaleJobProcedure { schema: schema.into(), name: "policy_retention".into() };
    row.key = current.key().unwrap();
    if duplicate {
        let mut duplicate = records[0].clone();
        let TelemetryRecord::Operational(row) = &mut duplicate else { unreachable!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
            culprit_core::facts::PostgresFact::TimescaleJobState(state),
        )) = &mut row.body
        else {
            unreachable!()
        };
        state.position += 1;
        row.key = state.key().unwrap();
        records.push(duplicate);
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Postgres(culprit_core::facts::PostgresFact::TimescaleJobsScope {
                    ..
                })),
        } = &mut source.observation
        else {
            unreachable!()
        };
        snapshot.records += 1;
        snapshot.sources.iter_mut().find(|source| source.source == TIMESCALE_JOBS_SOURCE).unwrap().records += 1;
    }
    archived_explanation(source, records).await
}

async fn archived_explanation(
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
) -> explanations::Explanation {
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
    let originals: &[&dyn OriginalProjection<NativeProjection>] = &[&original];
    let result = explanations::IncidentExplanations::new(originals)
        .for_episode_in(&episode, crate::fixture_admission::fixture_roster())
        .unwrap();
    for evidence in &result.context_evidence {
        let reference = evidence.reference.as_ref().unwrap();
        let (resolved, position) = ReferenceIndex::new(originals).resolve(reference).unwrap().unwrap();
        assert!(matches!(&resolved.records()[position].row().record,
            TelemetryRecord::Operational(row) if matches!(row.body,culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(culprit_core::facts::PostgresFact::TimescaleJobState(_))) | culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(culprit_core::facts::PostgresFact::TimescaleContinuousAggregate(_))))));
    }
    assert_eq!(warehouse.work(), work);
    result
}

#[tokio::test]
async fn retained_history_labels_and_verified_current_policies_keep_their_own_provenance() {
    let explanation = policy_incident(JobsCase::Failed, "_timescaledb_functions", false).await;
    let detail = explanation.mechanism.unwrap().render();
    assert!(detail.contains("reported_schema.reported_procedure"));
    assert!(detail.contains("may come from the current job definition"));
    assert!(detail.contains("_timescaledb_functions.policy_retention"));
    assert!(explanation.action.unwrap().render().contains("retention cutoff"));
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
        assert!(!explanation.action.unwrap().render().contains("retention cutoff"));
        assert_eq!(explanation.context_evidence.len(), usize::from(current));
    }
}

#[tokio::test]
async fn a_current_refresh_target_with_a_finite_pending_range_keeps_its_own_receipt() {
    for matches_target in [true, false] {
        let (source, mut records) = jobs_evidence(JobsCase::AggregateNameMatchesCurrentJob);
        for entry in &mut records {
            let TelemetryRecord::Operational(row) = entry else { unreachable!() };
            if let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                culprit_core::facts::PostgresFact::TimescaleJobState(state),
            )) = &mut row.body
            {
                state.procedure = TimescaleJobProcedure {
                    schema: "_timescaledb_functions".into(),
                    name: "policy_refresh_continuous_aggregate".into(),
                };
                if !matches_target {
                    state.hypertable.as_mut().unwrap().schema = "other".into();
                }
                row.key = state.key().unwrap();
            }
        }
        let answer = archived_explanation(source, records).await;
        assert_eq!(answer.context_evidence.len(), if matches_target { 2 } else { 1 });
        assert_eq!(answer.mechanism.unwrap().render().contains("2026-11-14T01:59:59Z"), matches_target);
    }
}

#[tokio::test]
async fn a_materialization_deadline_replays_the_measured_boundary_and_objective_without_a_source_read() {
    let (source, records) = jobs_evidence(JobsCase::MaterializationDeadline);
    let report = archived_explanation(source, records).await;
    let mechanism = report.mechanism.unwrap().render();
    assert!(mechanism.contains("public.hourly readings"));
    assert!(mechanism.contains("2026-11-15T07:00:00Z"));
    assert!(mechanism.contains("180-minute"));
    assert!(report.culprits.is_empty());
}
