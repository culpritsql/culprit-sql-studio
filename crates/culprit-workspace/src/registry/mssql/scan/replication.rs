use culprit_core::{
    ErrorCode, SourceState,
    facts::{EngineFact, MssqlFact},
    telemetry::{ObservationReadContext, ReplicationFact},
};
use culprit_mssql_provider::{native_test_support::scan_inspection, sources};

#[tokio::test]
async fn bound_replication_pressure_validates_facts_round_trip_and_registered_outcomes() {
    let (pressure, _, _) = scan_inspection::replication_scan_fixture(3, false).await;
    let pressure = culprit_core::facts::mssql::bind_pressure(pressure.unwrap());
    let raw = pressure.native.replication.as_ref().unwrap();
    assert!(raw.is_valid());
    assert!(matches!(raw.context.clone().into_observation(), ObservationReadContext::Collector { .. }));
    assert!(raw.context.native().is_none());
    assert_eq!(raw.sources[0].state, SourceState::Collected);
    assert!(raw.sources[0].complete_scope);
    assert_eq!(raw.observations.len(), 2);
    let ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::AvailabilityGroup(remote))) = &raw.observations[1].fact
    else {
        panic!()
    };
    assert_eq!(remote.progress.recovery_lsn.as_deref(), Some("9999999999999999999999999"));
    assert_eq!(pressure.replicas.len(), 1);
    let facts: Vec<ReplicationFact> = raw.observations.iter().map(|obs| obs.fact.clone()).collect();
    let encoded = serde_json::to_vec(&facts).unwrap();
    assert_eq!(serde_json::from_slice::<Vec<ReplicationFact>>(&encoded).unwrap(), facts);

    let (mi_pressure, _, _) = scan_inspection::replication_scan_fixture(8, false).await;
    let mi_pressure = culprit_core::facts::mssql::bind_pressure(mi_pressure.unwrap());
    let raw = mi_pressure.native.replication.as_ref().unwrap();
    assert!(raw.is_valid());
    assert_eq!(raw.sources[0].state, SourceState::Collected);
    assert_eq!(raw.sources[1].state, SourceState::Unavailable);
    assert_eq!(raw.sources[1].error_code, Some(ErrorCode::PermissionDenied));
    assert!(!raw.sources[1].complete_scope);

    let (_, _, coverage) = scan_inspection::replication_scan_fixture(8, true).await;
    let unregistered: Vec<_> = coverage
        .outcomes()
        .into_iter()
        .map(|outcome| outcome.source)
        .filter(|id| {
            !culprit_core::source_id::ALL.contains(&id.as_str())
                && !sources::ALL.iter().any(|source| source.name == id.as_str())
        })
        .collect();
    assert!(unregistered.is_empty(), "unregistered scan outcomes: {unregistered:?}");
}
