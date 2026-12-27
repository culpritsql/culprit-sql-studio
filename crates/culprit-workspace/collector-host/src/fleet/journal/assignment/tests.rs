use super::*;
use crate::fleet::{
    admission_state::{FocusedJob, IntentIdentity, WorkKey, focus_family_key},
    journal::ScheduleJournal,
    scheduler::{FocusEnrollment, Outcome, ScheduledCollection, Work},
};
use chrono::{DateTime, Utc};
use culprit_model::plan::digest;
use culprit_protocol::{CollectionBudget, CollectionSubject, DatasetFields, collector_fleet::ActivityPolicy};
use std::{collections::BTreeMap, time::Duration};

/// What the schedule knows about a question is all that these tests need of it.
struct Questions;
impl ScheduleDomain for Questions {
    type Intent = FocusedJob;
    type Checkpoint = ();
    const MAX_FOCUSED_STAGES_PER_EPISODE: usize = 1;
    fn identity(question: &FocusedJob) -> Result<IntentIdentity<'_>> {
        Ok(IntentIdentity {
            key: question.key.clone(),
            episode_stage_key: question.episode_stage_key.clone(),
            episode_id: &question.episode_id,
            recipe_id: &question.recipe_id,
            recipe_version: question.recipe_version,
            budget: &question.budget,
            subject: question.subject.clone(),
        })
    }
}
type Journal = ScheduleJournal<Questions>;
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

fn question(about: &FleetTarget<String>) -> FocusedJob {
    let of = |part: &str| digest(format!("{part}:{}", about.id).as_bytes());
    FocusedJob {
        key: of("question"),
        episode_id: of("incident"),
        episode_stage_key: of("stage"),
        recipe_id: "who-blocks".into(),
        recipe_version: 1,
        target: about.id.clone(),
        connection: about.connection.clone(),
        subject: about.subject.clone(),
        resource: about.admission_group.clone(),
        family: focus_family_key(&about.id, "who-blocks").unwrap(),
        budget: CollectionBudget::default(),
        cooldown_seconds: 60,
        live: None,
        refused_before: false,
    }
}

/// The reads whose progress is saved.
fn progress(directory: &Path) -> Vec<String> {
    let journal = Connection::open(directory.join(SCHEDULE_JOURNAL_FILENAME)).unwrap();
    let mut jobs = journal.prepare("SELECT id FROM jobs ORDER BY id").unwrap();
    jobs.query_map([], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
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
    end(journal, scheduler, now, wall, Outcome::Complete).await;
}

async fn end(
    journal: &Journal,
    scheduler: &mut Scheduler<String>,
    now: Duration,
    wall: DateTime<Utc>,
    outcome: Outcome,
) {
    scheduler.finish(now, outcome).unwrap();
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

/// Somebody took a dead database out of the list, also one whose last read never came back.
#[tokio::test]
async fn a_target_leaves_with_its_progress_and_its_pool_keeps_the_rest_that_it_owes() {
    for (group, interrupted) in [("pool", false), ("pool", true), ("other", false), ("other", true)] {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("fleet");
        let both = inventory(&[("dead", "pool"), ("kept", group)]);
        let journal = Journal::open(&directory, &both, "one").await.unwrap();
        let wall = Utc::now();
        let mut scheduler = start(&journal, &both, wall).await;
        let [dead, kept] = ["dead", "kept"].map(|target| scheduler.keys_of(target).remove(0));
        for job in [&dead, &kept] {
            journal.save(job, &()).await.unwrap();
        }
        assert_eq!(begin(&journal, &mut scheduler, Duration::ZERO, wall).await, "dead");
        if !interrupted {
            finish(&journal, &mut scheduler, Duration::ZERO, wall).await;
        }
        let before = journal.scheduler().await.unwrap().unwrap();
        drop(journal);

        let rest = inventory(&[("kept", group)]);
        let journal = Journal::open(&directory, &rest, "one").await.unwrap();
        let after = journal.scheduler().await.unwrap().unwrap();
        assert_eq!(after.jobs.keys().collect::<Vec<_>>(), [&kept]);
        assert_eq!((after.families.len(), after.jobs[&kept].turn), (1, before.jobs[&kept].turn));
        assert_eq!(after.resources.keys().collect::<Vec<_>>(), [group]);
        assert_eq!(after.clock.pending_job, None);
        assert_eq!(progress(&directory), [kept.as_str()]);
        assert_eq!(journal.left_connections().await.unwrap(), BTreeMap::from([("dead".into(), "pool".into())]));
        let mut scheduler = start(&journal, &rest, wall).await;
        let waits = scheduler.take(Duration::ZERO).unwrap().is_none();
        assert_eq!(waits, group == "pool", "only the pool that they shared rests after the read");
        drop(journal);

        // Put back into the list, it starts over.
        let journal = Journal::open(&directory, &both, "one").await.unwrap();
        assert!(journal.left_connections().await.unwrap().is_empty(), "the inventory says again where it belongs");
        let joined = journal.scheduler().await.unwrap().unwrap();
        assert_eq!((joined.jobs[&dead].attempts, joined.jobs.len()), (0, 2));
        start(&journal, &both, wall).await;
    }
}

#[tokio::test]
async fn the_open_questions_about_a_target_leave_with_it() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("fleet");
    let both = inventory(&[("dead", "pool"), ("kept", "pool")]);
    let journal = Journal::open(&directory, &both, "one").await.unwrap();
    let wall = Utc::now();
    let mut scheduler = start(&journal, &both, wall).await;
    for target in &both.targets {
        let enrolled = scheduler.enqueue_focus(question(target), Duration::ZERO, wall).unwrap();
        let FocusEnrollment::Enqueued(update) = enrolled else { panic!("a new question") };
        scheduler.persisted(journal.enqueue_focused(question(target), *update).await.unwrap()).unwrap();
    }
    // Stop with a question admitted. Removing its database must forget its place in
    // the rotation while preserving the charge for work that could still have run.
    let mut now = Duration::ZERO;
    let mut at = wall;
    for _ in 0..=both.targets.len() {
        let delay = scheduler.wait(now);
        now += delay;
        at += chrono::TimeDelta::from_std(delay).unwrap();
        let work = scheduler.take(now).unwrap().unwrap();
        let update = scheduler.admission_checkpoint(now, at).unwrap();
        scheduler.persisted(journal.update_scheduler(update).await.unwrap()).unwrap();
        if let Work::Focused(asked) = work {
            assert_eq!(asked.target, "dead");
            break;
        }
        finish(&journal, &mut scheduler, now, at).await;
    }
    let before = journal.scheduler().await.unwrap().unwrap();
    let pool = &before.resources["pool"];
    assert_eq!(pool.last_question.as_ref().unwrap().target, "dead");
    drop(journal);

    let rest = inventory(&[("kept", "pool")]);
    let journal = Journal::open(&directory, &rest, "one").await.unwrap();
    let kept = question(&rest.targets[0]);
    let state = journal.scheduler().await.unwrap().unwrap();
    assert_eq!(state.focused.keys().collect::<Vec<_>>(), [&kept.key]);
    assert_eq!(state.focused_families.keys().collect::<Vec<_>>(), [&kept.family]);
    assert_eq!(journal.focused_intents().await.unwrap(), [kept]);
    let after = &state.resources["pool"];
    assert!(after.last_question.is_none());
    assert_eq!(serde_json::to_value(&after.delays).unwrap(), serde_json::to_value(&pool.delays).unwrap());
    assert!(start(&journal, &rest, at).await.wait(Duration::ZERO) > Duration::ZERO);
}

#[tokio::test]
async fn a_connection_that_left_is_forgotten_by_name() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("fleet");
    let all = inventory(&[("first", "pool"), ("second", "server"), ("kept", "pool")]);
    drop(Journal::open(&directory, &all, "one").await.unwrap());
    let journal = Journal::open(&directory, &inventory(&[("kept", "pool")]), "one").await.unwrap();
    journal.forget_left(&["first".into(), "never-saved".into()]).await.unwrap();
    assert_eq!(journal.left_connections().await.unwrap(), BTreeMap::from([("second".into(), "server".into())]));
}

/// With one target less, the others are read more often again. What was saved before can ask for a longer wait.
#[tokio::test]
async fn a_read_that_comes_more_often_waits_no_longer_than_its_new_period_allows() {
    let every = |seconds| {
        let mut inventory = inventory(&[("kept", "pool")]);
        let settings = ScheduledCollection::Snapshot { dataset: DatasetFields::Settings };
        inventory.targets[0].schedules =
            vec![FleetSchedule { every_seconds: seconds, ..schedule("settings", settings) }];
        inventory
    };
    let (slow, fast) = (every(86_400), every(120));
    // The second one failed. It comes back early, and the time that this saves is as long as the period.
    for outcome in [Outcome::Complete, Outcome::ReadStopped] {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("fleet");
        let journal = Journal::open(&directory, &slow, "one").await.unwrap();
        let wall = Utc::now();
        let mut scheduler = start(&journal, &slow, wall).await;
        begin(&journal, &mut scheduler, Duration::ZERO, wall).await;
        end(&journal, &mut scheduler, Duration::ZERO, wall, outcome).await;
        drop(journal);

        let journal = Journal::open(&directory, &fast, "one").await.unwrap();
        let scheduler = start(&journal, &fast, wall).await;
        let wait = scheduler.wait(Duration::ZERO);
        assert!(wait > Duration::ZERO && wait < Duration::from_secs(1_200), "{wait:?}");
    }
}

#[tokio::test]
async fn no_saved_read_may_become_another_one() {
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
        |target| target.connection = "elsewhere".into(),
        |target| target.admission_group = "elsewhere".into(),
        |target| drop(target.schedules.pop()),
        |target| target.schedules[0].id = "renamed".into(),
        |target| target.schedules[0].jitter_seconds = 1,
        |target| target.schedules[0].budget.max_queries -= 1,
        |target| {
            let policy = ActivityPolicy { blocked_after_ms: 31_000, ..Default::default() };
            target.schedules[0].collection = ScheduledCollection::Activity { policy };
        },
        |target| {
            target.schedules[1].collection =
                ScheduledCollection::QueryHistory { lookback_seconds: 14_400, reconcile_seconds: 14_400 };
        },
        |target| {
            target.schedules[2].collection =
                ScheduledCollection::ResourceHistory { window_seconds: 1_200, overlap_seconds: 59 };
        },
        |target| {
            target.schedules[3].collection =
                ScheduledCollection::DeadlockHistory { window_seconds: 1_200, overlap_seconds: 59 };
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
    // The periods and windows follow the number of targets, in both directions.
    for inventory in [&longer, &saved] {
        drop(Journal::open(&directory, inventory, "one").await.unwrap());
        let kept = saved_inventory::<String>(&directory, "one").unwrap().unwrap();
        assert_eq!(serde_json::to_value(&kept).unwrap(), serde_json::to_value(inventory).unwrap());
    }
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
