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
mod unreached;

pub(crate) use culprit_collector::diagnostics::FOCUSED_COOLDOWN_SECONDS;
pub(super) use execution::failed;
pub(super) use planning::MAX_PRIMARY_STAGES_PER_EPISODE;
pub(super) use queue::QueueOwners;
pub(super) use round_time::RoundTime;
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
}

impl Investigations {
    pub fn new(inventory: &FleetInventory, shard: &str) -> Self {
        Self {
            targets: inventory.targets.iter().filter(|target| target.shard == shard).cloned().collect(),
            bindings: RouteBindings::default(),
            maintenance: queue::Maintenance::default(),
        }
    }

    pub fn route_available(&self, job: &FocusedJob) -> bool {
        self.bindings.get(&job.target).is_some()
    }

    /// The route of this target leads to another database, so none of its questions can be asked there.
    pub fn forget_route(&mut self, target: &str) {
        self.bindings.invalidate(target);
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
        // A finished poll replaces what the last one knew, or confirms what the operational read of its server knew. Any
        // other read says nothing about the route, unless it went over a different one.
        let bound = self.bindings.get(&job.target);
        let went_another_way = bound.zip(route).is_some_and(|(bound, route)| bound.revision != route);
        let is_poll = matches!(job.schedule.collection, ScheduledCollection::Activity { .. });
        let stays = |bound: &routes::RouteBinding| is_poll && bound.is_confirmed_by(result) || bound.outlasts(result);
        let ended = finds_route(&job.subject, &job.schedule.collection) && !bound.is_some_and(stays);
        if ended || went_another_way {
            self.bindings.invalidate(&job.target);
        }
        if shared_owner_baseline(&job.subject, &job.schedule.collection)
            && result.event.status == CollectionStatus::Complete
            && let (Some(capture), Some(source), Some(revision)) = (&result.event.capture, &result.source, route)
            && let Some((owner, verified, _)) = outbox.diagnostic_owner(capture).await?
        {
            if verified != *source {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            self.bindings.observe_shared(&job.target, source, owner, revision)?;
        } else if (is_poll || DiagnosticSourceKind::supports_collection(job.schedule.collection.collection()))
            && result.event.status == CollectionStatus::Complete
            && let (Some(source), Some(revision)) = (&result.source, route)
            && RouteBindings::accepts_source(source)
        {
            // Only a poll knows who was connected, and only the operational read of a server knows its databases. If another
            // regular read took their place, a question that waits for its turn would find no way any more.
            let bound = self.bindings.get(&job.target);
            if self.has_operational_read(&job.target) || bound.is_some_and(|bound| bound.stays_after(source)) {
                self.bindings.answered(&job.target, source);
            } else {
                self.bindings.observe(&job.target, source, revision)?;
            }
        }
        Ok(())
    }

    /// The operational read of a whole server finds the way for the incidents of all its databases, so no other read of
    /// that server takes its place, not even before the first one. Where nobody plans it, as for a MySQL group, the other
    /// reads find the way for the incidents of the server itself.
    fn has_operational_read(&self, target: &str) -> bool {
        self.targets.iter().filter(|planned| planned.id == target).any(|planned| {
            planned.schedules.iter().any(|schedule| shared_owner_baseline(&planned.subject, &schedule.collection))
        })
    }
}

pub(super) fn is_baseline(job: &Job) -> bool {
    finds_route(&job.subject, &job.schedule.collection)
        || DiagnosticSourceKind::supports_collection(job.schedule.collection.collection())
}

/// The read that every other question about a target depends on.
fn finds_route(subject: &CollectionSubject, collection: &ScheduledCollection) -> bool {
    matches!(collection, ScheduledCollection::Activity { .. }) || shared_owner_baseline(subject, collection)
}

fn shared_owner_baseline(subject: &CollectionSubject, collection: &ScheduledCollection) -> bool {
    matches!(subject, CollectionSubject::Shared { .. })
        && matches!(collection, ScheduledCollection::Snapshot { dataset: SnapshotDataset::Operational })
}
