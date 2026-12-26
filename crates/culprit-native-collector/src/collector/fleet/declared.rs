//! What the engines declare about the reads of this shard, and what the scheduler makes of it: how long a server keeps
//! what a read brings, and what a read adds to while it runs. The scheduler itself knows no engine.
use super::{
    FleetBackend,
    schedule::{Job, Scheduler},
};
use culprit_core::telemetry::{BuiltinCaptureFiles, RecipeDescriptor, RecipeSelector};
use culprit_model::Result;
use culprit_protocol::recipes::ReadUse;
use std::collections::{BTreeMap, BTreeSet};

/// By connection. One whose reads can't be listed isn't here, because the read itself says what is wrong with it.
pub(super) struct Declared(BTreeMap<String, Vec<RecipeDescriptor>>);

impl Declared {
    pub fn new(backend: &dyn FleetBackend<BuiltinCaptureFiles>, scheduler: &Scheduler) -> Self {
        let connections = scheduler.periodic_jobs().map(|job| &job.connection).collect::<BTreeSet<_>>();
        let recipes = |connection: &String| Some((connection.clone(), backend.telemetry_recipes(connection).ok()?));
        Self(connections.into_iter().filter_map(recipes).collect())
    }

    /// The recipes that answer this schedule.
    pub fn of(&self, job: &Job) -> impl Iterator<Item = &RecipeDescriptor> {
        let selector = RecipeSelector::Collection(job.schedule.collection.collection());
        self.0.get(&job.connection).into_iter().flatten().filter(move |recipe| {
            recipe.selector == selector && recipe.subjects.iter().any(|subject| subject.accepts(&job.subject))
        })
    }

    /// Tells the scheduler which loads each read and each question adds to. It says so again after every start, because
    /// another version can declare something else.
    pub fn tell_uses(&self, scheduler: &mut Scheduler) -> Result<()> {
        let uses = |job: &Job| Some((job.key.clone(), agreed(self.of(job))?));
        for (key, uses) in scheduler.periodic_jobs().filter_map(uses).collect::<Vec<_>>() {
            scheduler.read_uses(&key, uses)?;
        }
        let mut by_id = BTreeMap::<_, Vec<_>>::new();
        for recipe in self.0.values().flatten() {
            by_id.entry(&*recipe.id).or_default().push(recipe);
        }
        for (id, recipes) in by_id {
            if let Some(uses) = agreed(recipes.into_iter()) {
                scheduler.question_uses(id, uses);
            }
        }
        Ok(())
    }
}

/// What all of them declare. If one declares nothing or something else, nobody knows, and the read waits for every load.
fn agreed<'a>(mut recipes: impl Iterator<Item = &'a RecipeDescriptor>) -> Option<ReadUse> {
    let uses = recipes.next()?.uses?;
    recipes.all(|other| other.uses == Some(uses)).then_some(uses)
}
