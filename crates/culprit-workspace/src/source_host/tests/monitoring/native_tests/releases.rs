//! A server of each release that the baselines are approved for, polled by a collector in Standard as a customer runs it.

use super::*;

const CONNECTION: &str = "owned-builtin-pg-release";

#[tokio::test]
#[ignore = "requires an owned PostgreSQL 14, 15, 16, 17, 18 or 19 server with pg_stat_statements"]
async fn a_standard_collector_polls_a_server_of_every_release_that_its_baselines_are_approved_for() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let source = owned::connection_spec();
    let (config, workspace) = configured_workspace(&source, "CULPRIT_PREVIEW_PG_PASSWORD", &root, CONNECTION);
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    let inventory = plan.inventory.as_ref().unwrap();
    let journal = FleetJournal::open(&root.join("fleet"), inventory, &config.shard).await.unwrap();
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.join("outbox"), OutboxLimits::default()).unwrap();
    let backend = plan.backend(&workspace);
    let mut events = Vec::new();
    {
        let mut runner = FleetRunner::new(&backend, inventory, &config.shard, &journal, &mut outbox).unwrap();
        let first_polls = u32::try_from(baselines().len()).unwrap();
        clock::run_without_waiting(&mut runner, &CancellationToken::new(), first_polls, |event| {
            events.push(event.clone());
            Ok(())
        })
        .await
        .unwrap();
    }
    events.sort_by(|one, other| one.schedule.cmp(&other.schedule));
    let polled: Vec<_> =
        events.iter().map(|event| (event.schedule.as_str(), event.status == CollectionStatus::Complete)).collect();
    assert_eq!(polled, baselines().into_iter().map(|read| (read, true)).collect::<Vec<_>>(), "{events:#?}");
    for event in &events {
        let manifest = outbox.verify(&event.capture.as_ref().unwrap().observation_id).await.unwrap();
        eprintln!("{}: {} queries", event.schedule, manifest.source_queries);
        assert!(manifest.source_queries <= most_queries(&event.schedule));
    }
}
