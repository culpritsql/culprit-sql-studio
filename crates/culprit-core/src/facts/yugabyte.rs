//! YugabyteDB native facts (`YugabyteFact`).

use crate::facts::singleton::{is_maintenance, snapshot_field};
use culprit_yugabyte_knowledge::evidence::YsqlTerminationObservation;

use culprit_model::identity::NativeIdentity;

use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{ObservationBody, SnapshotDraft as Snapshot};
use culprit_model::waits::ActivityHistory;
use culprit_yugabyte_portable::reports::{NodeResources, TerminationHistory};

use culprit_yugabyte_knowledge::evidence::YugabyteFact;

impl ObservationBody {
    pub(crate) fn terminated_query(&self) -> Option<&YsqlTerminationObservation> {
        let Self::Engine(EngineFact::Yugabyte(YugabyteFact::Termination(point))) = self else { return None };
        Some(point)
    }
}

// The shared host owns the authenticated description and retained row population.
pub(super) trait YugabyteEnvelope {
    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool;
    fn redact_maintenance_statement(&mut self, redact_fn: &dyn Fn(&mut NativeIdentity));
    fn maintenance_statement(&self) -> Option<&NativeIdentity>;
    fn maintenance_progress_entry(
        &self,
        limitations: &mut Vec<String>,
    ) -> culprit_model::error::Result<crate::MaintenanceProgressEntry>;
}

impl YugabyteEnvelope for YugabyteFact<MaintenanceProgressSnapshot> {
    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::Termination(point) => point.fits_capture(
                &source.target,
                &source.partition,
                &source.source,
                source.observation.snapshot().map(|snapshot| snapshot.observed_until.as_str()),
            ),
            _ => false,
        }
    }

    fn redact_maintenance_statement(&mut self, redact_fn: &dyn Fn(&mut NativeIdentity)) {
        if let Self::MaintenanceProgress(point) = self
            && let Some(statement) = &mut point.statement
        {
            redact_fn(statement);
        }
    }

    fn maintenance_statement(&self) -> Option<&NativeIdentity> {
        match self {
            Self::MaintenanceProgress(point) => point.statement.as_ref(),
            _ => None,
        }
    }

    fn maintenance_progress_entry(
        &self,
        limitations: &mut Vec<String>,
    ) -> culprit_model::Result<crate::MaintenanceProgressEntry> {
        use culprit_model::{Error, locate_error, t};
        let row = self
            .maintenance_point()
            .ok_or_else(|| locate_error!(Error::invalid(t!("view.maintenance_progress.invalid"))))?;
        let key = row.key()?;
        Self::collect_maintenance_limitations([self], limitations);
        let (explanation, metrics) = culprit_yugabyte_knowledge::maintenance_progress::explain_work(&row.progress);
        Ok(crate::analysis::maintenance_progress::build_entry(
            key,
            row.actor.clone(),
            row.database_oid.clone(),
            row.relation_reference(),
            row.index_reference(),
            row.command,
            row.phase.clone(),
            None,
            None,
            explanation,
            metrics,
        ))
    }
}

impl Snapshot {
    pub(crate) fn activity_history(&self) -> Option<&ActivityHistory> {
        activity_history(self)
    }
}

snapshot_field!(Yugabyte, YugabyteFact::ActivityHistory(ActivityHistory) => activity_history,
    edit activity_history_mut,
    set set_activity_history(ActivityHistory)
);

impl Snapshot {
    pub(crate) fn termination_history(&self) -> Option<&TerminationHistory> {
        termination_history(self)
    }
}

snapshot_field!(Yugabyte, YugabyteFact::TerminationHistory(TerminationHistory) => termination_history,
    edit termination_history_mut,
    set set_termination_history(TerminationHistory)
);

impl Snapshot {
    pub(crate) fn node_resources(&self) -> Option<&NodeResources> {
        node_resources(self)
    }
}

snapshot_field!(Yugabyte, YugabyteFact::NodeResources(NodeResources) => node_resources,
    edit node_resources_mut,
    set set_node_resources(NodeResources)
);

snapshot_field!(Yugabyte, YugabyteFact::MaintenanceProgressRead(MaintenanceProgressSnapshot) => maintenance_progress_read,
    via is_maintenance
);

/// Attach a plan finalized by its native owner to the host report.
pub fn bind_plan(
    plan: culprit_model::plan::PlanWire<culprit_yugabyte_portable::plan::OwnerFacts>,
) -> culprit_model::error::Result<culprit_portable_roster::BuiltinPlan> {
    if plan.engine_id() != &culprit_yugabyte_portable::ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    let (portable, native) = plan.into_parts();
    culprit_portable_roster::BuiltinPlan::from_parts(
        portable,
        native.map(|facts| culprit_portable_roster::AnyNativePlan::Yugabyte(Box::new(facts))),
    )
}

pub fn bind_sessions(
    owner: culprit_model::ResolvedEngine,
    read: culprit_yugabyte_knowledge::interactive::YsqlSessions,
) -> crate::LiveState {
    let waits = read.locks.into_iter().map(|lock| lock.map_native(|never| match never {})).collect::<Vec<_>>();
    let blocking = crate::blocking::analyze_in(owner.spec(), &read.sessions, &waits, &[]);
    crate::LiveState {
        taken_at: read.taken_at,
        sessions: read.sessions,
        blocking,
        notes: read.notes,
        session_actions: read.session_actions,
        session_actions_note: read.session_actions_note,
        waits: vec![],
        activity_census: None,
        session_census: None,
        session_action_route: None,
    }
}
pub fn bind_progress(read: culprit_yugabyte_knowledge::interactive::YsqlProgress) -> crate::QueryProgress {
    let mut progress =
        crate::QueryProgress::unobserved(&read.session, culprit_portable_roster::engine_ids::YUGABYTE, read.taken_at);
    progress.running = read.running;
    progress.state = read.state;
    progress.wait = read.wait;
    progress.elapsed_ms = read.elapsed_ms;
    progress.statement = read.statement;
    progress.phase = read.phase;
    progress.note = read.note;
    if let Some(plan) = read.plan {
        match bind_plan(plan) {
            Ok(plan) => progress.plan = Some(plan),
            Err(_) => {
                progress.note =
                    Some(culprit_yugabyte_knowledge::interactive::append_unplanned_note(progress.note.as_deref()));
            }
        }
    }
    progress
}
