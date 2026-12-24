use culprit_core::{ResolvedSnapshot, SnapshotAcquisition, redact};
use culprit_model::snapshot_options::SnapshotOptions;
use culprit_mysql_provider::native_test_support::acquire_scan_fixture;
use culprit_portable_roster::engine_ids;
use culprit_protocol::SourceShutdown;

#[tokio::test]
async fn installed_scan_rejects_a_foreign_owner_and_shares_the_upstream_host_and_the_exact_counter() {
    let roster = culprit_portable_roster::builtin_roster();
    let options = SnapshotOptions { plans: 0, ..Default::default() };
    let acquisition = || async {
        SnapshotAcquisition::from_mysql(acquire_scan_fixture(&options, SourceShutdown::Quiescent, true).await.unwrap())
    };
    assert!(acquisition().await.compose(roster.require(&engine_ids::SQLITE).unwrap(), &roster).is_err());
    let owner = roster.require(&engine_ids::MYSQL).unwrap();
    let snapshot = acquisition().await.compose(owner, &roster).unwrap();
    let pressure = snapshot.pressure.as_ref().unwrap();
    assert_eq!(pressure.replicas[0].lag_seconds, Some(30.0));
    assert!(pressure.native.replication.as_ref().unwrap().is_valid());
    let connections = pressure.native.connection_outcomes.as_ref().unwrap();
    assert!(connections.is_valid());
    assert_eq!(connections.observations[0].counters.counters[0].value.integer(), Some(0));
    use culprit_model::resources::ConnectionOutcomeMetricKind::{
        AbortedClientConnections, ConnectionAttempts, ConnectionErrorsSelect, FailedConnectionAttempts,
    };
    for metric in [FailedConnectionAttempts, ConnectionAttempts, AbortedClientConnections, ConnectionErrorsSelect] {
        assert!(connections.rate(metric).is_none());
    }
    assert!(pressure.signals.is_empty());
    let view = ResolvedSnapshot::open(&snapshot, &roster, owner).unwrap();
    let shared = redact::redact_snapshot_in(&view).unwrap();
    let published = serde_json::to_string(&shared.pressure).unwrap();
    assert!(published.contains("upstream.example.invalid"), "a shared copy hides values, not the names of hosts");
    assert!(published.contains("9007199254740993"));
}

#[tokio::test]
async fn installed_scan_preserves_the_native_table_wait_label() {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&engine_ids::MYSQL).unwrap();
    let options = SnapshotOptions { plans: 0, top_queries: 7, ..Default::default() };
    let input = acquire_scan_fixture(&options, SourceShutdown::Quiescent, false).await.unwrap();
    let draft = SnapshotAcquisition::from_mysql(input).compose(owner, &roster).unwrap();
    assert_eq!(draft.waits[0].category, "Table IO");
    assert_eq!(draft.waits[0].wait_ms, Some(10.0));
    assert_eq!(draft.waits[0].tasks, Some(2.0));
}
