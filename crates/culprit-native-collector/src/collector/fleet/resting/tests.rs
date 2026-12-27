use super::*;
use crate::collector::fleet::{scheduler::Outcome, test_support};

/// The run before left a list, and its pool may have gone on since then.
#[tokio::test]
async fn the_status_names_a_pool_from_its_rest_until_one_of_its_databases_answers() {
    let root = tempfile::tempdir().unwrap();
    let mut inventory = test_support::servers(ScheduledCollection::Activity { policy: Default::default() });
    for target in &mut inventory.targets {
        target.admission_group = "sales".into();
        target.schedules[0].budget = test_support::budget_of_a_poll();
    }
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = test_support::outbox(&root.path().join("outbox")).await;
    let before = RestingPool {
        pool: "sales".into(),
        since: "2026-01-05T10:00:00Z".into(),
        databases: ["orders", "billing"].map(str::to_owned),
    };
    outbox.records().resting_pools(std::slice::from_ref(&before)).await.unwrap();
    assert_eq!(outbox.status(1, None).await.unwrap().resting_pools, [before]);
    let backend = test_support::Backend::new();
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    let (mut now, mut asked) = (Duration::ZERO, Vec::new());
    for (outcome, rests) in [(Outcome::Unanswered, false), (Outcome::Unanswered, true), (Outcome::Complete, false)] {
        now += runner.scheduler.wait(now);
        let Work::Scheduled(job) = runner.scheduler.take(now).unwrap().unwrap() else { panic!("only polls") };
        runner.scheduler.finish(now, outcome).unwrap();
        runner.tell_resting_pools().await.unwrap();
        let shown = runner.storage.outbox.status(1, None).await.unwrap().resting_pools;
        let databases = shown.iter().map(|pool| (pool.pool.as_str(), pool.databases.to_vec())).collect::<Vec<_>>();
        asked.push(job.connection);
        let expected = rests.then(|| ("sales", asked.clone()));
        assert_eq!(databases, expected.into_iter().collect::<Vec<_>>());
        let since = |pool: &RestingPool| culprit_model::parse_utc_instant(&pool.since).unwrap();
        assert!(shown.iter().all(|pool| since(pool) >= runner.resting.began - Duration::from_secs(1)));
    }
}
