//! A scan of the new engine, from the Workspace registry to a report and to a shared copy.

use culprit_core::SnapshotAcquisition;
use culprit_model::snapshot_options::SnapshotOptions;
use culprit_protocol::connection::ConnectionSpec;
use culprit_seventh_provider::{CACHE_PATH, CUSTOMER_VALUE, ID, SOURCES};
use culprit_workspace::registry;

#[tokio::test]
async fn a_scan_of_the_new_engine_becomes_a_report_and_its_shared_copy_holds_no_customer_value() {
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&ID).unwrap();
    assert_eq!(registry::sources(ID), SOURCES);

    let spec = ConnectionSpec { engine: Some(ID), ..Default::default() };
    let provider = registry::provider(&spec).unwrap();
    let scan = provider.acquire("trial", &SnapshotOptions::default()).await.unwrap();
    let mut scan = scan.compose(engine, &roster).unwrap();
    let report = culprit_core::analysis::analyze_admitted(scan.clone(), &[], &roster, engine).unwrap();
    assert_eq!(report.snapshot.server.engine, ID);
    assert!(serde_json::to_string(&report).unwrap().contains(CUSTOMER_VALUE));

    let opened = culprit_core::ResolvedSnapshot::open(&scan, &roster, engine).unwrap();
    let shared = serde_json::to_string(&culprit_core::redact::redact_snapshot_in(&opened).unwrap()).unwrap();
    assert!(shared.contains(CACHE_PATH), "a path is not customer data");
    assert!(!shared.contains(CUSTOMER_VALUE));

    scan.observations.push(scan.observations.last().unwrap().clone());
    assert!(SnapshotAcquisition::from_snapshot(scan).is_err(), "a fact has one place in a snapshot");
}
