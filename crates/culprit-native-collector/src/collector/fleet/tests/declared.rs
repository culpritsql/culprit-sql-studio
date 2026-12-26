//! The scheduler learns from the engine what each read adds to. It can't know that by itself.
use super::*;
use culprit_core::telemetry::RecipeDescriptor;
use culprit_protocol::recipes::{ReadUse, RecipeSubject};

fn recipe(id: &str, selector: RecipeSelector, uses: Option<ReadUse>) -> RecipeDescriptor {
    RecipeDescriptor {
        id: id.into(),
        version: 1,
        purpose: culprit_protocol::RecipePurpose::Baseline,
        selector,
        subjects: vec![RecipeSubject::Database],
        budget: culprit_protocol::CollectionBudget::default(),
        admission: RecipeAdmission::Unqualified,
        keeps_seconds: None,
        uses,
        late_by_seconds: 0,
    }
}

#[tokio::test(start_paused = true)]
async fn the_scheduler_knows_what_the_engine_declares_and_takes_everything_else_for_a_read_that_adds_to_every_load() {
    let schedule = ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings };
    let read = || RecipeSelector::Collection(schedule.collection());
    let question = || RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution);
    let inventory = servers(schedule.clone());
    let frugal = ReadUse { workers: false, ..ReadUse::EVERYTHING };
    let log = Some(ReadUse { log_writes: false, ..ReadUse::EVERYTHING });
    // By what the first of the three servers offers: what its read and its question then add to.
    for (offers, of_read, of_question) in [
        (vec![recipe("read", read(), Some(frugal)), recipe("question", question(), log)], frugal, log),
        (vec![recipe("read", read(), None), recipe("question", question(), None)], ReadUse::EVERYTHING, None),
        // Two that don't agree.
        (vec![recipe("a", read(), Some(frugal)), recipe("b", read(), log)], ReadUse::EVERYTHING, None),
        (vec![], ReadUse::EVERYTHING, None),
    ] {
        let root = tempfile::tempdir().unwrap();
        let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
        let mut outbox = outbox(&root.path().join("outbox")).await;
        let backend = Backend::new();
        *backend.recipes.lock().unwrap() = Some(("first", offers));
        let runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
        let uses = |connection: &str| {
            let job = runner.scheduler.periodic_jobs().find(|job| job.connection == connection).unwrap();
            runner.scheduler.use_of_read(&job.key)
        };
        assert_eq!((uses("first"), uses("second")), (of_read, ReadUse::EVERYTHING));
        assert_eq!(runner.scheduler.use_of_question("question"), of_question);
    }
}
