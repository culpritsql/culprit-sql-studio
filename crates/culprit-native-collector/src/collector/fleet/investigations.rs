//! Existing fleet admission owns targeted work; offline evidence never grants native authority by itself.

use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{CollectionStatus, CollectionSubject, RefusedFollowup};
mod evidence;
mod execution;
mod planning;
mod queue;
mod refusals;
mod round_time;
mod routes;

pub(crate) use culprit_collector::diagnostics::FOCUSED_COOLDOWN_SECONDS;
pub(super) use execution::failed;
pub(super) use planning::MAX_PRIMARY_STAGES_PER_EPISODE;
pub(super) use queue::QueueOwners;
pub(super) use routes::RouteBindings;
#[cfg(test)]
mod tests;

use super::{FleetJournal, admission_state::FocusedJob, schedule::Job, work::WorkResult};
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::locate_error;

pub(super) struct Investigations {
    targets: Vec<FleetTarget>,
    bindings: RouteBindings,
    maintenance: queue::Maintenance,
    searched_at: std::time::Duration,
}

/// Polls that leave no time at all, on a slow disk or in a busy fleet, would keep every question from being planned. So
/// a search that has waited for this long goes first.
const LONGEST_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

impl Investigations {
    pub fn new(inventory: &FleetInventory, shard: &str) -> Self {
        Self {
            targets: inventory.targets.iter().filter(|target| target.shard == shard).cloned().collect(),
            bindings: RouteBindings::default(),
            maintenance: queue::Maintenance::default(),
            searched_at: std::time::Duration::ZERO,
        }
    }

    pub fn route_available(&self, job: &FocusedJob) -> bool {
        self.bindings.get(&job.target).is_some()
    }

    /// The route of this target leads to another database, so none of its questions can be asked there.
    pub fn forget_route(&mut self, target: &str) {
        self.bindings.invalidate(target);
    }

    /// How long the next search for questions may take.
    pub fn search_time(&self) -> std::time::Duration {
        self.bindings.search_time.limit()
    }

    pub fn search_is_overdue(&self, now: std::time::Duration) -> bool {
        now >= self.searched_at + LONGEST_WAIT
    }

    /// An answer proves the route up to its own time, so what it raises can be asked at once. A refusal that the next
    /// incidents would get too is remembered, and the event says how long the follow-up rests.
    pub async fn completed_focus(
        &mut self,
        journal: &FleetJournal,
        job: &FocusedJob,
        result: &mut WorkResult,
        now: std::time::Duration,
    ) -> Result<()> {
        if let (CollectionStatus::Complete, Some(source)) = (&result.event.status, &result.source) {
            self.bindings.answered(&job.target, source);
            self.bindings.refusals.forget(&job.family);
        }
        let Some(issue) = refusals::lasting(result) else { return Ok(()) };
        let lacks_permission = issue.lacks_permission();
        let rest_hours = (refusals::rest(&issue).as_secs() / 3600) as u32;
        let is_new = self.bindings.remember_refusal(job, issue, now);
        let missing_right = if lacks_permission {
            journal.focused_intent(&job.key).await?.and_then(|intent| intent.focus.missing_right())
        } else {
            None
        };
        result.event.refused_followup = Some(RefusedFollowup {
            rest_hours,
            missing_right: missing_right.map(|right| right.render()),
            repeated: !is_new,
        });
        Ok(())
    }

    pub async fn completed_baseline(
        &mut self,
        job: &Job,
        result: &WorkResult,
        route: Option<&str>,
        outbox: &mut crate::collector::outbox::Outbox,
    ) -> Result<()> {
        if !is_baseline(job) {
            return Ok(());
        }
        // A finished poll replaces what the last one knew. Any other read says nothing about the route, unless it went
        // over a different one.
        let bound = self.bindings.get(&job.target);
        let went_another_way = bound.zip(route).is_some_and(|(bound, route)| bound.revision != route);
        let ended = finds_route(job) && !bound.is_some_and(|bound| bound.outlasts(result));
        if ended || went_another_way {
            self.bindings.invalidate(&job.target);
        }
        if shared_owner_baseline(job)
            && result.event.status == CollectionStatus::Complete
            && let (Some(capture), Some(source), Some(revision)) = (&result.event.capture, &result.source, route)
            && let Some((owner, verified, _)) = outbox.diagnostic_owner(capture).await?
        {
            if verified != *source {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            self.bindings.observe_shared(&job.target, source, owner, revision)?;
        }
        if (matches!(job.schedule.collection, ScheduledCollection::Activity { .. })
            || DiagnosticSourceKind::supports_collection(job.schedule.collection.collection()))
            && result.event.status == CollectionStatus::Complete
            && let (Some(source), Some(revision)) = (&result.source, route)
            && RouteBindings::accepts_source(source)
        {
            self.bindings.observe(&job.target, source, revision)?;
        }
        Ok(())
    }
}

pub(super) fn is_baseline(job: &Job) -> bool {
    finds_route(job) || DiagnosticSourceKind::supports_collection(job.schedule.collection.collection())
}

/// The read that every other question about a target depends on.
fn finds_route(job: &Job) -> bool {
    matches!(job.schedule.collection, ScheduledCollection::Activity { .. }) || shared_owner_baseline(job)
}

fn shared_owner_baseline(job: &Job) -> bool {
    matches!(job.subject, CollectionSubject::Shared { .. })
        && matches!(job.schedule.collection, ScheduledCollection::Snapshot { dataset: SnapshotDataset::Operational })
}
