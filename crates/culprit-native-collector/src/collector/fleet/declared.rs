//! What the engines declare about the reads of this shard, and what the scheduler makes of it: how long a server keeps
//! what a read brings, and what a read adds to while it runs. The scheduler itself knows no engine.
use super::{
    FleetBackend, FleetRunner, Work,
    expiring::Retention,
    schedule::{Job, Scheduler},
};
use crate::collector::diagnostics::DiagnosticPolicies;
use culprit_core::telemetry::{BuiltinCaptureFiles, RecipeDescriptor, RecipeSelector};
use culprit_model::Result;
use culprit_protocol::recipes::ReadUse;
use std::{collections::BTreeMap, sync::Arc};

/// What each connection answered. All that goes by it goes by the same answer, so nobody else asks at the start.
#[derive(Default)]
pub(super) struct Declared(BTreeMap<String, Vec<RecipeDescriptor>>);

impl Declared {
    /// Asks this connection and tells its diagnosis. If it can't answer or its list is invalid, it isn't here, and the
    /// fleet asks it again after each of its reads.
    pub fn ask(
        &mut self,
        backend: &dyn FleetBackend<BuiltinCaptureFiles>,
        connection: &str,
        diagnostics: &mut DiagnosticPolicies,
    ) -> Result<()> {
        let recipes = backend.telemetry_recipes(connection)?;
        if diagnostics.connections().contains(connection) {
            diagnostics.set_recipes(connection, recipes.clone())?;
        }
        self.0.insert(connection.to_owned(), recipes);
        Ok(())
    }

    /// The recipes that answer this schedule.
    pub fn of(&self, job: &Job) -> impl Iterator<Item = &RecipeDescriptor> {
        let selector = RecipeSelector::Collection(job.schedule.collection.collection());
        self.0.get(&job.connection).into_iter().flatten().filter(move |recipe| {
            recipe.selector == selector && recipe.subjects.iter().any(|subject| subject.accepts(&job.subject))
        })
    }

    /// Tells the scheduler which loads each read and each question adds to. It says so again after every start, because
    /// another version can declare something else, and whenever one more connection has answered.
    pub fn tell_uses(&self, scheduler: &mut Scheduler) -> Result<()> {
        let uses = |job: &Job| Some((job.key.clone(), agreed(self.of(job))?));
        for (key, uses) in scheduler.periodic_jobs().filter_map(uses).collect::<Vec<_>>() {
            scheduler.read_uses(&key, uses)?;
        }
        let mut by_id = BTreeMap::<_, Vec<_>>::new();
        for recipe in self.0.values().flatten() {
            by_id.entry(&*recipe.id).or_default().push(recipe);
        }
        let agreed = |(id, recipes): (&str, Vec<_>)| Some((id.to_owned(), agreed(recipes.into_iter())?));
        scheduler.question_uses(by_id.into_iter().filter_map(agreed).collect());
        Ok(())
    }
}

impl FleetRunner<'_> {
    /// After each read of a connection that couldn't answer at the start, because its cause can end while the fleet runs.
    /// Asking it reaches no server. Says its name if it was named as unusable and no longer is.
    pub(super) fn ask_again(&mut self, work: &Work) -> Result<Option<String>> {
        let connection = match work {
            Work::Scheduled(job) => &job.connection,
            Work::Focused(job) => &job.connection,
        };
        if self.declared.0.contains_key(connection) {
            return Ok(None);
        }
        let diagnostics = Arc::make_mut(&mut self.diagnostics);
        let is_right = self.backend.validate_target(connection);
        // Otherwise nothing has changed. It has been named, and its reads say what is wrong, too.
        if is_right.and_then(|()| self.declared.ask(self.backend, connection, diagnostics)).is_err() {
            return Ok(None);
        }
        self.declared.tell_uses(&mut self.scheduler)?;
        self.retention = Retention::declared(&self.declared, &self.scheduler);
        if self.unusable.remove(connection).is_none() {
            return Ok(None);
        }
        self.storage.outbox.records().reads_another_connection();
        Ok(Some(connection.clone()))
    }
}

/// What all of them declare. If one declares nothing or something else, nobody knows, and the read waits for every load.
fn agreed<'a>(mut recipes: impl Iterator<Item = &'a RecipeDescriptor>) -> Option<ReadUse> {
    let uses = recipes.next()?.uses?;
    recipes.all(|other| other.uses == Some(uses)).then_some(uses)
}
