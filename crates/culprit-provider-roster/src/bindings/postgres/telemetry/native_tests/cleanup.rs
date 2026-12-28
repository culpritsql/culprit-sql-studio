//! Read the actual pgoutput slot, qualify its complete roster, and restore the incident's exact evidence.

use culprit_postgres_knowledge::diagnostic_incident::PostgresDiagnosticIncident;
use culprit_postgres_knowledge::retention::{CLEANUP_SLOT_ATTENTION_XIDS, CleanupHorizon};

use super::owned_fixture::{capture_parent, specification};
use super::*;
use culprit_protocol::{CollectionBudget, CollectionSubject};

#[tokio::test]
#[ignore = "requires dev/smoke-providers.py postgres-vacuum-horizon"]
async fn native_vacuum_horizon() {
    let budget = CollectionBudget::default();
    let connection = specification("culprit_smoke", budget.clone()).await;
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Cleanup),
        budget,
    };
    let mut captured = capture_parent(&connection, request, &CancellationToken::new()).await;
    captured.verify_original().await;
    let evidence = captured.original_evidence();
    let observed = diagnostic_original_observed_until(captured.source()).unwrap();
    let result = evidence.observe(None, &[], observed).unwrap();
    let [revision] = result.revisions.as_slice() else {
        panic!("expected the fixture slot to hold one catalog horizon")
    };
    assert!(evidence.starts_episode(&revision.episode).unwrap());
    assert!(evidence.matches_episode(&revision.episode));
    let DiagnosticSignal::OriginalObservation {
        condition:
            DiagnosticOriginalCondition::Provider {
                incident:
                    ProviderIncident::Engine(EngineIncident::Postgres(PostgresDiagnosticIncident::PostgresCleanupHorizon {
                        pin,
                    })),
            },
        ..
    } = &revision.episode.signal
    else {
        panic!("expected the vacuum horizon")
    };
    assert_eq!(pin.name, "held_catalog");
    assert_eq!(pin.horizon, CleanupHorizon::Catalog);
    let points = captured
        .records
        .iter()
        .filter(|row| revision.episode.original_observation_matches(captured.source(), &row.record))
        .collect::<Vec<_>>();
    let [point] = points.as_slice() else { panic!("only the confirmed slot should match") };
    let TelemetryRecord::Operational(row) = &point.record else { panic!("expected the native holder") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::Retention(holder),
    )) = &row.body
    else {
        panic!("expected the native holder")
    };
    assert!(holder.transactions_behind(CleanupHorizon::Catalog).unwrap() >= CLEANUP_SLOT_ATTENTION_XIDS);
}
