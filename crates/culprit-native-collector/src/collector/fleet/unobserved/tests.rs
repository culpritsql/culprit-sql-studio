use super::*;
use crate::collector::fleet::{test_support, work::Checkpoint};
use culprit_model::DatabaseIdentity;
use culprit_protocol::ChangedDatabase;

const MINUTE: Duration = Duration::from_secs(60);

fn database(incarnation: &str) -> DatabaseIdentity {
    let database = test_support::Backend::new().database.into_inner().unwrap();
    DatabaseIdentity { incarnation: Some(incarnation.into()), ..database }
}
fn key(database: impl Into<CollectionTarget>) -> String {
    diagnostic_checkpoint_key(&database.into(), DIAGNOSTIC_CONTROLLER_VERSION).unwrap()
}

#[test]
fn a_database_has_to_be_unread_for_an_hour_without_a_break() {
    let mut unobserved = Unobserved::default();
    let (saved, read) = (["kept", "left"].map(String::from), BTreeSet::from(["kept".to_owned()]));
    let mut look = |read: Option<&BTreeSet<String>>, minute| unobserved.overdue(saved.to_vec(), read, MINUTE * minute);
    let left = ["left".to_owned()];
    assert!(look(Some(&read), 0).is_empty());
    assert!(look(Some(&read), 59).is_empty());
    assert_eq!(look(Some(&read), 60), left);
    assert_eq!(look(Some(&read), 65), left, "until it has no saved incident");

    let everything = saved.iter().cloned().collect();
    assert!(look(Some(&everything), 70).is_empty(), "somebody reads it again");
    assert!(look(Some(&read), 75).is_empty());
    assert!(look(None, 100).is_empty(), "one that nobody knows can be this one");
    assert!(look(Some(&read), 140).is_empty(), "it begins anew");
    assert_eq!(look(Some(&read), 200), left);
}

#[test]
fn a_look_comes_at_once_and_then_every_few_minutes() {
    let mut unobserved = Unobserved::default();
    assert!(unobserved.is_due(Duration::ZERO));
    unobserved.next_look = LOOK_EVERY;
    assert!(!unobserved.is_due(LOOK_EVERY - MINUTE) && unobserved.is_due(LOOK_EVERY));
}

/// A server that is down keeps its incidents. What the journal knows of its reads names the database.
#[tokio::test]
async fn a_database_counts_as_read_until_its_connection_is_gone_or_leads_elsewhere() {
    let root = tempfile::tempdir().unwrap();
    let mut inventory = test_support::servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    inventory.targets.truncate(2);
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = test_support::outbox(&root.path().join("outbox")).await;
    let backend = test_support::Backend::new();
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    let jobs = runner.scheduler.periodic_jobs().map(|job| (job.target.clone(), job.key.clone()));
    let jobs = jobs.collect::<BTreeMap<_, _>>();
    let shows = async |target: &str, database: DatabaseIdentity| {
        let checkpoint = Checkpoint { target: Some(database.into()), ..Checkpoint::default() };
        journal.save(&jobs[target], &checkpoint).await.unwrap();
    };
    assert_eq!(runner.databases_read().await.unwrap().all(), None);
    shows("first", database("a")).await;
    assert_eq!(runner.databases_read().await.unwrap().all(), None, "the second one can lead to any database");
    shows("second", database("b")).await;
    let both = BTreeSet::from([key(database("a")), key(database("b"))]);
    assert_eq!(runner.databases_read().await.unwrap().all(), Some(both));

    // Somebody restored the first one under another ID.
    let change = ChangedDatabase {
        target: "first".into(),
        connection: "first".into(),
        expected: database("a"),
        found: database("restored"),
    };
    runner.holds.hold_database(&journal, &mut runner.scheduler, change, Duration::ZERO).await.unwrap();
    let second = BTreeSet::from([key(database("b"))]);
    assert_eq!(runner.databases_read().await.unwrap().all(), Some(second));
}

/// A database can have several reads. One that never worked says nothing about the others.
#[tokio::test]
async fn one_read_is_enough_to_know_where_a_connection_leads_and_a_shared_resource_needs_none() {
    let root = tempfile::tempdir().unwrap();
    let mut inventory = test_support::database_and_pool_inventory();
    let mut second = inventory.targets[0].schedules[0].clone();
    second.id = "another".into();
    second.collection = ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings };
    inventory.targets[0].schedules.push(second);
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = test_support::outbox(&root.path().join("outbox")).await;
    let backend = test_support::Backend::new();
    let runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    assert_eq!(runner.databases_read().await.unwrap().all(), None);
    let job = runner.scheduler.periodic_jobs().find(|job| job.subject == CollectionSubject::Database).unwrap();
    let checkpoint = Checkpoint { target: Some(database("a").into()), ..Checkpoint::default() };
    journal.save(&job.key, &checkpoint).await.unwrap();
    let CollectionSubject::Shared { resource } = &inventory.targets[1].subject else { panic!("a pool") };
    let expected = BTreeSet::from([key(database("a")), key(CollectionTarget::Shared(resource.clone()))]);
    assert_eq!(runner.databases_read().await.unwrap().all(), Some(expected));
}
