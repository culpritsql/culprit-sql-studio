//! A failed run and its current policy definition keep separate clocks and original row receipts.

use super::*;
use crate::capture_fixtures::jobs::{JobsCase, jobs_evidence};
use culprit_core::evidence::NativeProjection;
use culprit_evidence::original_projection::references::ReferenceIndex;
use culprit_postgres_knowledge::timescale::jobs::evidence::{TIMESCALE_JOBS_SOURCE, TimescaleJobProcedure};

async fn policy_incident(case: JobsCase, schema: &str, duplicate: bool) -> culprit_checks::case::JudgedExplanation {
    let (source, records) = policy_rows(case, schema, duplicate);
    archived_explanation(source, records).await
}

fn policy_rows(case: JobsCase, schema: &str, duplicate: bool) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut records) = jobs_evidence(case);
    let TelemetryRecord::Operational(row) = &mut records[0] else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(current),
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
            culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(state),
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
                Some(culprit_core::facts::EngineFact::Postgres(
                    culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobsScope { .. },
                )),
        } = &mut source.observation
        else {
            unreachable!()
        };
        snapshot.records += 1;
        snapshot.sources.iter_mut().find(|source| source.source == TIMESCALE_JOBS_SOURCE).unwrap().records += 1;
    }
    (source, records)
}

fn original_episode(original: &NativeProjection<'_>) -> DiagnosticEpisode {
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
    update.revisions[0].episode.finish_original_observation_planning().unwrap()
}

async fn archived_explanation(
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
) -> culprit_checks::case::JudgedExplanation {
    let fixture =
        ReadOnlyFixture::capture_at(source, records, 300, "2026-11-15T12:00:00Z", "2026-11-15T12:00:02Z").await;
    let warehouse = Warehouse::open(fixture, false).await;
    let capture = hydrate(&warehouse, EvidenceFamily::OperationalSamples).await;
    let original = capture.verified_original().unwrap();
    let work = warehouse.work();
    let episode = original_episode(&original);
    let originals: &[&NativeProjection<'_>] = &[&original];
    let result = explanations::IncidentExplanations::new(originals)
        .for_episode_in(&episode, crate::fixture_admission::fixture_roster())
        .unwrap();
    for evidence in &result.explanation.context_evidence {
        let reference = evidence.reference.as_ref().unwrap();
        let (resolved, position) = ReferenceIndex::new(originals).resolve(reference).unwrap().unwrap();
        assert!(matches!(&resolved.records()[position].row().record,
            TelemetryRecord::Operational(row) if matches!(row.body,culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(_))) | culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(culprit_postgres_knowledge::facts::PostgresFact::TimescaleContinuousAggregate(_))))));
    }
    assert_eq!(warehouse.work(), work);
    result
}

#[tokio::test]
async fn the_same_job_in_two_captures_keeps_its_own_policy_and_exact_receipt_on_repeat_reads() {
    async fn policy(sequence: u64, schema: &str) -> EvidenceCapture {
        let (source, records) = policy_rows(JobsCase::Failed, schema, false);
        let fixture =
            ReadOnlyFixture::capture_at(source, records, sequence, "2026-11-15T12:00:00Z", "2026-11-15T12:00:02Z")
                .await;
        let warehouse = Warehouse::open(fixture, false).await;
        hydrate(&warehouse, EvidenceFamily::OperationalSamples).await
    }

    let native = policy(300, "_timescaledb_functions").await;
    let custom = policy(301, "user_schema").await;
    let native = native.verified_original().unwrap();
    let custom = custom.verified_original().unwrap();
    // Recovery attests the same synthetic local manifest for these two distinct captures.
    // The local digest alone cannot identify which current policy was actually recorded.
    assert_ne!(native.capture(), custom.capture());
    assert_eq!(native.capture_manifest_sha256(), custom.capture_manifest_sha256());
    let originals: &[&NativeProjection<'_>] = &[&native, &custom];
    for order in [[(&custom, false), (&native, true)], [(&native, true), (&custom, false)]] {
        let history = explanations::IncidentExplanations::new(originals);
        for (original, retention) in order.into_iter().cycle().take(4) {
            let answer = history
                .for_episode_in(&original_episode(original), crate::fixture_admission::fixture_roster())
                .unwrap()
                .explanation;
            assert_eq!(answer.action.unwrap().render().contains("retention cutoff"), retention);
            let [receipt] = answer.context_evidence.as_slice() else {
                panic!("expected exactly the selected definition")
            };
            let expected = original.reference(0).unwrap();
            assert_eq!(receipt.capture, expected.capture_ref());
            assert_eq!(receipt.reference.as_ref(), Some(&expected));
        }
    }
}

#[tokio::test]
async fn retained_history_labels_and_verified_current_policies_keep_their_own_provenance() {
    let explanation = policy_incident(JobsCase::Failed, "_timescaledb_functions", false).await.explanation;
    let detail = explanation.claimed();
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
        let explanation = policy_incident(case, schema, duplicate).await.explanation;
        assert!(!explanation.action.unwrap().render().contains("retention cutoff"));
        assert_eq!(explanation.context_evidence.len(), usize::from(current));
    }
}

/// What was said, as a shared copy shows it. A time is no value of a customer.
fn shared(answer: &culprit_protocol::derived_diagnosis::explanation::IncidentExplanation) -> String {
    let owner = crate::fixture_admission::fixture_engine(&culprit_portable_roster::engine_ids::POSTGRES);
    let mut answer = answer.clone();
    answer.claims.iter_mut().for_each(|(_, said)| *said = said.shared(owner.grammar()).unwrap());
    answer.claimed()
}

#[tokio::test]
async fn a_current_refresh_target_with_a_finite_pending_range_keeps_its_own_receipt() {
    for matches_target in [true, false] {
        let (source, mut records) = jobs_evidence(JobsCase::AggregateNameMatchesCurrentJob);
        for entry in &mut records {
            let TelemetryRecord::Operational(row) = entry else { unreachable!() };
            if let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(state),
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
        let answer = archived_explanation(source, records).await.explanation;
        assert_eq!(answer.context_evidence.len(), if matches_target { 2 } else { 1 });
        assert_eq!(answer.claimed().contains("2026-11-14T01:59:59Z"), matches_target);
        assert_eq!(shared(&answer), answer.claimed());
    }
}

#[tokio::test]
async fn a_materialization_deadline_replays_the_measured_boundary_and_objective_without_a_source_read() {
    let (source, records) = jobs_evidence(JobsCase::MaterializationDeadline);
    let report = archived_explanation(source, records).await;
    assert!(report.blames_no_statement());
    let mechanism = report.explanation.claimed();
    assert_eq!(shared(&report.explanation), mechanism);
    assert!(mechanism.contains("public.hourly readings"));
    assert!(mechanism.contains("2026-11-15T07:00:00Z"));
    assert!(mechanism.contains("180-minute"));
}
