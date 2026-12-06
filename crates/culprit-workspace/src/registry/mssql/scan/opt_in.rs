use culprit_core::{Coverage, SnapshotOptIn};
use culprit_mssql_provider::native_test_support::scan_inspection;

fn assert_opt_in_sources(opt_in: SnapshotOptIn, coverage: &Coverage) {
    let owner = culprit_portable_roster::builtin_roster().require(&culprit_mssql_portable::ID).unwrap();
    let outcomes = coverage.outcomes();
    let mut actual = outcomes.iter().map(|outcome| outcome.source.as_str()).collect::<Vec<_>>();
    let mut declared = culprit_core::native_spec(owner).snapshot_opt_in_sources(opt_in).to_vec();
    actual.sort_unstable();
    declared.sort_unstable();
    assert_eq!(actual, declared, "{opt_in:?}");
}

#[tokio::test]
async fn opt_in_spec_matches_task_space_coverage() {
    let coverage = scan_inspection::opt_in_task_space_coverage().await;
    assert_opt_in_sources(SnapshotOptIn::TaskSpace, &coverage);
}

#[tokio::test]
async fn opt_in_spec_matches_shared_resources_coverage() {
    let coverage = scan_inspection::opt_in_shared_resources_coverage().await;
    assert_opt_in_sources(SnapshotOptIn::SharedResources, &coverage);
}

#[tokio::test]
async fn opt_in_spec_matches_memory_failures_coverage() {
    let coverage = scan_inspection::opt_in_memory_failures_coverage().await;
    assert_opt_in_sources(SnapshotOptIn::MemoryFailures, &coverage);
}

#[tokio::test]
async fn opt_in_spec_matches_request_memory_coverage() {
    let coverage = scan_inspection::opt_in_request_memory_coverage().await;
    assert_opt_in_sources(SnapshotOptIn::RequestMemory, &coverage);
}

#[tokio::test]
async fn opt_in_spec_matches_native_failures_and_agent_inventory_binding() {
    let (inventory, coverage) = scan_inspection::opt_in_native_failures_coverage().await;
    assert_opt_in_sources(SnapshotOptIn::NativeFailures, &coverage);
    assert!(culprit_core::facts::mssql::bind_agent_inventory(inventory).is_valid_read(true));
    let empty_inventory = scan_inspection::opt_in_empty_agent_inventory().await;
    assert!(culprit_core::facts::mssql::bind_agent_inventory(empty_inventory).is_valid_read(true));
}

#[tokio::test]
async fn opt_in_spec_matches_page_wait_targets_coverage() {
    let coverage = scan_inspection::opt_in_page_wait_targets_coverage().await;
    assert_opt_in_sources(SnapshotOptIn::PageWaitTargets, &coverage);
}
