use super::*;
use crate::fleet::{
    admission_state::{IntentIdentity, WorkKey},
    journal::ScheduleJournal,
    scheduler::{Outcome, ScheduledCollection, Work},
};
use chrono::{DateTime, Utc};
use culprit_protocol::{CollectionBudget, CollectionSubject, DatasetFields, collector_fleet::ActivityPolicy};

struct NoQuestions;
impl ScheduleDomain for NoQuestions {
    type Intent = ();
    type Checkpoint = ();
    const MAX_FOCUSED_STAGES_PER_EPISODE: usize = 1;
    fn identity(_: &()) -> Result<IntentIdentity<'_>> {
        Err(state_failed())
    }
}
type Journal = ScheduleJournal<NoQuestions>;
type Inventory = FleetInventory<String>;

const DAY: Duration = Duration::from_secs(86_400);

fn schedule(id: &str, collection: ScheduledCollection<String>) -> FleetSchedule<String> {
    let budget = CollectionBudget::default();
    FleetSchedule { id: id.into(), every_seconds: 600, jitter_seconds: 0, collection, budget }
}

fn target(id: &str, group: &str) -> FleetTarget<String> {
    let poll = ScheduledCollection::Activity { policy: ActivityPolicy::default() };
    FleetTarget {
        id: id.into(),
        connection: id.into(),
        subject: CollectionSubject::Database,
        shard: "one".into(),
        admission_group: group.into(),
        schedules: vec![schedule("live", poll)],
    }
}

fn inventory(targets: &[(&str, &str)]) -> Inventory {
    FleetInventory { targets: targets.iter().map(|(id, group)| target(id, group)).collect() }
}

/// What a collector does when it starts.
async fn start(journal: &Journal, inventory: &Inventory, wall: DateTime<Utc>) -> Scheduler<String> {
    let mut scheduler = Scheduler::new(inventory, "one").unwrap();
    match journal.scheduler().await.unwrap() {
        Some(state) => {
            scheduler.restore(state, Duration::ZERO, wall).unwrap();
            if let Some(checkpoint) = scheduler.resumed_admission_checkpoint(Duration::ZERO, wall).unwrap() {
                scheduler.persisted(journal.update_scheduler(checkpoint).await.unwrap()).unwrap();
            }
        }
        None => {
            let state = scheduler.initial_state(Duration::ZERO, wall).unwrap();
            scheduler.persisted(journal.initialize_scheduler(state).await.unwrap()).unwrap();
        }
    }
    scheduler
}

/// The target of the read that starts now. Its admission is saved, and its end isn't yet.
async fn begin(journal: &Journal, scheduler: &mut Scheduler<String>, now: Duration, wall: DateTime<Utc>) -> String {
    let Some(Work::Scheduled(job)) = scheduler.take(now).unwrap() else { panic!("nothing is due") };
    let checkpoint = scheduler.admission_checkpoint(now, wall).unwrap();
    scheduler.persisted(journal.update_scheduler(checkpoint).await.unwrap()).unwrap();
    job.target
}

async fn finish(journal: &Journal, scheduler: &mut Scheduler<String>, now: Duration, wall: DateTime<Utc>) {
    scheduler.finish(now, Outcome::Complete).unwrap();
    let checkpoint = scheduler.completion_checkpoint(now, wall).unwrap();
    scheduler.persisted(journal.update_scheduler(checkpoint).await.unwrap()).unwrap();
}

#[tokio::test]
async fn a_target_that_joins_is_read_first_and_every_other_one_keeps_its_rest_and_its_turn() {
    for interrupted in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("fleet");
        let before = inventory(&[("first", "pool"), ("second", "other")]);
        let journal = Journal::open(&directory, &before, "one").await.unwrap();
        // The collector was away for a day.
        let wall = Utc::now() - DAY;
        let mut scheduler = start(&journal, &before, wall).await;
        assert_eq!(begin(&journal, &mut scheduler, Duration::ZERO, wall).await, "first");
        if !interrupted {
            finish(&journal, &mut scheduler, Duration::ZERO, wall).await;
        }
        let saved = journal.scheduler().await.unwrap().unwrap();
        drop(journal);

        let after = inventory(&[("first", "pool"), ("joins", "pool"), ("second", "other"), ("third", "new")]);
        let journal = Journal::open(&directory, &after, "one").await.unwrap();
        let grown = journal.scheduler().await.unwrap().unwrap();
        assert_eq!((grown.jobs.len(), grown.resources.len(), grown.families.len()), (4, 3, 4));
        assert_eq!(grown.clock.sequence, saved.clock.sequence + 2);
        assert_eq!(grown.clock.wall, saved.clock.wall, "the time without a collector makes no read late");
        assert_eq!(matches!(grown.clock.pending_job, Some(WorkKey::Scheduled { .. })), interrupted);
        for (key, job) in &saved.jobs {
            let (now, then) = (&grown.jobs[key], job);
            assert_eq!(serde_json::to_value(&now.delay).unwrap(), serde_json::to_value(&then.delay).unwrap());
            assert_eq!((now.attempts, now.turn), (then.attempts, then.turn + 2));
        }

        let wall = grown.clock.wall;
        let mut scheduler = start(&journal, &after, wall).await;
        // Its own pool still rests after the read of its neighbour.
        assert_eq!(begin(&journal, &mut scheduler, Duration::ZERO, wall).await, "third");
        finish(&journal, &mut scheduler, Duration::ZERO, wall).await;
        assert_eq!(begin(&journal, &mut scheduler, Duration::ZERO, wall).await, "second");
        finish(&journal, &mut scheduler, Duration::ZERO, wall).await;
        assert!(scheduler.take(Duration::ZERO).unwrap().is_none(), "the pool rests");
        assert_eq!(begin(&journal, &mut scheduler, DAY, wall + DAY).await, "joins");
    }
}

#[tokio::test]
async fn an_inventory_without_saved_progress_can_grow_and_a_clock_that_was_set_back_takes_nothing_away() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("fleet");
    let one = inventory(&[("first", "pool")]);
    drop(Journal::open(&directory, &one, "one").await.unwrap());
    let two = inventory(&[("first", "pool"), ("second", "pool")]);
    let journal = Journal::open(&directory, &two, "one").await.unwrap();
    assert!(journal.scheduler().await.unwrap().is_none());
    let ahead = Utc::now() + DAY;
    drop(start(&journal, &two, ahead).await);
    drop(journal);

    let three = inventory(&[("first", "pool"), ("second", "pool"), ("third", "pool")]);
    let journal = Journal::open(&directory, &three, "one").await.unwrap();
    let state = journal.scheduler().await.unwrap().unwrap();
    assert_eq!(state.clock.wall, ahead, "the saved delays were measured with it");
    assert_eq!(state.jobs.len(), 3);
    start(&journal, &three, ahead).await;
}

#[tokio::test]
async fn no_saved_read_may_leave_or_become_another_one() {
    type Change = fn(&mut FleetTarget<String>);
    let windows =
        |lookback_seconds, reconcile_seconds| ScheduledCollection::QueryHistory { lookback_seconds, reconcile_seconds };
    let resource =
        |window_seconds, overlap_seconds| ScheduledCollection::ResourceHistory { window_seconds, overlap_seconds };
    let deadlock =
        |window_seconds, overlap_seconds| ScheduledCollection::DeadlockHistory { window_seconds, overlap_seconds };
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("fleet");
    let mut saved = inventory(&[("first", "pool"), ("second", "pool")]);
    saved.targets[0].schedules.extend([
        schedule("queries", windows(14_400, 7_200)),
        schedule("load", resource(1_200, 60)),
        schedule("deadlocks", deadlock(1_200, 60)),
        schedule("settings", ScheduledCollection::Snapshot { dataset: DatasetFields::Settings }),
    ]);
    drop(Journal::open(&directory, &saved, "one").await.unwrap());

    let refused: &[Change] = &[
        |target| target.id = "renamed".into(),
        |target| target.connection = "elsewhere".into(),
        |target| target.admission_group = "elsewhere".into(),
        |target| (target.shard, target.admission_group) = ("two".into(), "two".into()),
        |target| drop(target.schedules.pop()),
        |target| target.schedules[0].id = "renamed".into(),
        |target| target.schedules[0].every_seconds = 599,
        |target| target.schedules[0].jitter_seconds = 1,
        |target| target.schedules[0].budget.max_queries -= 1,
        |target| {
            let policy = ActivityPolicy { blocked_after_ms: 31_000, ..Default::default() };
            target.schedules[0].collection = ScheduledCollection::Activity { policy };
        },
        |target| {
            target.schedules[1].collection =
                ScheduledCollection::QueryHistory { lookback_seconds: 14_399, reconcile_seconds: 7_200 };
        },
        |target| {
            target.schedules[1].collection =
                ScheduledCollection::QueryHistory { lookback_seconds: 14_400, reconcile_seconds: 7_199 };
        },
        |target| {
            target.schedules[1].collection =
                ScheduledCollection::QueryHistory { lookback_seconds: 14_400, reconcile_seconds: 14_400 };
        },
        |target| {
            target.schedules[2].collection =
                ScheduledCollection::ResourceHistory { window_seconds: 1_199, overlap_seconds: 60 };
        },
        |target| {
            target.schedules[2].collection =
                ScheduledCollection::ResourceHistory { window_seconds: 1_200, overlap_seconds: 59 };
        },
        |target| {
            target.schedules[3].collection =
                ScheduledCollection::DeadlockHistory { window_seconds: 1_199, overlap_seconds: 60 };
        },
        |target| target.schedules[4].collection = ScheduledCollection::Snapshot { dataset: DatasetFields::Tables },
        |target| {
            let (poll, catalog) = target.schedules.split_at_mut(4);
            std::mem::swap(&mut poll[0].collection, &mut catalog[0].collection);
        },
    ];
    for (position, change) in refused.iter().enumerate() {
        let mut wanted = saved.clone();
        change(&mut wanted.targets[0]);
        let error = Journal::open(&directory, &wanted, "one").await.err().unwrap_or_else(|| panic!("{position}"));
        assert_eq!(error.message, t!("fleet.assignment_changed"), "{position}");
    }
    let mut fewer = saved.clone();
    fewer.targets.remove(1);
    assert!(Journal::open(&directory, &fewer, "one").await.is_err());
    let kept = saved_inventory::<String>(&directory, "one").unwrap().unwrap();
    assert_eq!(serde_json::to_value(&kept).unwrap(), serde_json::to_value(&saved).unwrap(), "a refusal saves nothing");

    let mut longer = saved.clone();
    for schedule in &mut longer.targets[0].schedules {
        schedule.every_seconds = 1_200;
    }
    longer.targets[0].schedules[1].collection = windows(21_600, 10_800);
    longer.targets[0].schedules[2].collection = resource(2_400, 60);
    longer.targets[0].schedules[3].collection = deadlock(2_400, 60);
    longer.targets.reverse();
    drop(Journal::open(&directory, &longer, "one").await.unwrap());
    assert!(Journal::open(&directory, &saved, "one").await.is_err(), "the longer periods are the saved ones now");
}

#[tokio::test]
async fn only_the_same_release_and_shard_find_the_saved_inventory() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("fleet");
    assert!(saved_inventory::<String>(&directory, "one").unwrap().is_none(), "nothing has run yet");
    let mut inventory = inventory(&[("first", "pool"), ("second", "other")]);
    inventory.targets[1].shard = "two".into();
    let journal = Journal::open(&directory, &inventory, "one").await.unwrap();
    let found = saved_inventory::<String>(&directory, "one").unwrap().unwrap();
    assert_eq!(found.targets.len(), 2, "also while the collector runs");
    drop(journal);
    assert!(saved_inventory::<String>(&directory, "two").unwrap().is_none());
    // Another shard's targets aren't this journal's business.
    inventory.targets[1].id = "renamed".into();
    drop(Journal::open(&directory, &inventory, "one").await.unwrap());
    let path = directory.join(SCHEDULE_JOURNAL_FILENAME);
    Connection::open(&path).unwrap().pragma_update(None, "user_version", JOURNAL_VERSION - 1).unwrap();
    assert!(saved_inventory::<String>(&directory, "one").unwrap().is_none());
    // The commands that look into the state directory say the same as a start.
    let says = crate::journal_open::other_version(&path, JOURNAL_VERSION - 1, JOURNAL_VERSION).render();
    let refused = [
        Journal::open(&directory, &inventory, "one").await.err().unwrap(),
        super::super::recorded_gaps(&directory, None, 1).unwrap_err(),
        super::super::accept_database(&directory, "first").unwrap_err(),
    ];
    assert_eq!(refused.map(|error| error.message), [&*says; 3]);
}
