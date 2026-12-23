//! Existing fleet admission owns targeted work; offline evidence never grants native authority by itself.

use culprit_model::{ErrorCode, error_detail::CollectionStop};
use culprit_protocol::{CollectionStatus, CollectionSubject, FleetWork, RefusedFollowup, SourceWorkState};
mod evidence;
mod execution;
mod planning;
mod queue;
mod refusals;
mod routes;

pub(crate) use culprit_collector::diagnostics::FOCUSED_COOLDOWN_SECONDS;
pub(super) use execution::failed;
pub(super) use planning::MAX_PRIMARY_STAGES_PER_EPISODE;
pub(super) use queue::QueueOwners;
pub(super) use routes::RouteBindings;
#[cfg(test)]
mod tests;

use super::{FleetJournal, admission_state::FocusedJob, schedule::Job, scheduler::Outcome, work::WorkResult};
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

    pub fn planning_time(&self) -> std::time::Duration {
        planning::PLANNING_TIME
    }

    /// Only the source itself can say that a login lacks a right. A refusal before the read was sent doesn't count, and
    /// neither does a failed login or a busy server.
    pub async fn completed_focus(
        &mut self,
        journal: &FleetJournal,
        job: &FocusedJob,
        result: &mut WorkResult,
        now: std::time::Duration,
    ) -> Result<()> {
        let refused = result.event.error_code == Some(ErrorCode::PermissionDenied)
            && matches!(result.outcome, Outcome::FocusedRetry { source_work: SourceWorkState::Quiescent, .. });
        if !refused {
            return Ok(());
        }
        self.bindings.remember_refusal(job, now);
        let question = journal.focused_intent(&job.key).await?.map(|intent| intent.focus);
        let missing_right = match question {
            Some(DiagnosticFocus::SourceRead { focus }) => focus.question.missing_right(),
            _ => None,
        };
        result.event.refused_followup = Some(RefusedFollowup {
            rest_hours: (refusals::REST.as_secs() / 3600) as u32,
            missing_right: missing_right.map(|right| right.render()),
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
        // A checkpoint skip reads no source. Successful metadata and body steps
        // can preserve an existing route, but can never establish a new one.
        if result.event.status == CollectionStatus::Complete {
            match result.event.work {
                FleetWork::SkipCommitted => return Ok(()),
                FleetWork::DiscoverIntervals | FleetWork::ReadDefinitions
                    if self
                        .bindings
                        .get(&job.target)
                        .is_some_and(|binding| Some(binding.revision.as_str()) == route) =>
                {
                    return Ok(());
                }
                _ => {}
            }
        }
        self.bindings.invalidate(&job.target);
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
    matches!(job.schedule.collection, ScheduledCollection::Activity { .. })
        || DiagnosticSourceKind::supports_collection(job.schedule.collection.collection())
        || shared_owner_baseline(job)
}

fn shared_owner_baseline(job: &Job) -> bool {
    matches!(job.subject, CollectionSubject::Shared { .. })
        && matches!(job.schedule.collection, ScheduledCollection::Snapshot { dataset: SnapshotDataset::Operational })
}
