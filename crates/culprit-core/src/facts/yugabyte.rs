//! YugabyteDB native facts (`YugabyteFact`).

use culprit_yugabyte_knowledge::evidence::YsqlTerminationObservation;

use culprit_model::identity::NativeIdentity;
use culprit_protocol::NativeReadContext;

use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot, source_id};
use culprit_model::MeasurementScope;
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
    fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot>;
    fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot>;
    fn singleton_envelope(&self) -> Option<(&str, MeasurementScope)>;
    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool;
    fn fits_maintenance_progress_source(&self, source: &CollectionDescription) -> bool;
    fn matches_maintenance_progress_snapshot(&self, context: &NativeReadContext, result: &FocusedRequestResult)
    -> bool;
    fn redact_maintenance_statement(&mut self, redact_fn: &dyn Fn(&mut NativeIdentity));
    fn maintenance_statement(&self) -> Option<&NativeIdentity>;
    fn maintenance_progress_entry(&self) -> culprit_model::error::Result<crate::MaintenanceProgressEntry>;
}

impl YugabyteEnvelope for YugabyteFact<MaintenanceProgressSnapshot> {
    fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot> {
        match self {
            Self::MaintenanceProgressRead(v) => Some(v.as_ref()),
            _ => None,
        }
    }

    fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot> {
        match self {
            Self::MaintenanceProgressRead(v) => Some(v.as_mut()),
            _ => None,
        }
    }

    fn singleton_envelope(&self) -> Option<(&str, MeasurementScope)> {
        match self {
            Self::ActivityHistory(_) => Some((source_id::DOCDB_ACTIVITY_HISTORY, MeasurementScope::Database)),
            Self::TerminationHistory(_) => Some((source_id::DOCDB_TERMINATIONS, MeasurementScope::Server)),
            Self::NodeResources(_) => Some((source_id::DOCDB_NODE_RESOURCES, MeasurementScope::Server)),
            Self::MaintenanceProgressRead(v) => Some((v.source.as_str(), MeasurementScope::Database)),
            Self::Termination(_) | Self::MaintenanceProgress(_) => None,
        }
    }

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

    fn fits_maintenance_progress_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::MaintenanceProgress(point) => {
                maintenance_fits_source(source, |context, result| yugabyte_maintenance_matches(point, context, result))
            }
            _ => false,
        }
    }

    fn matches_maintenance_progress_snapshot(
        &self,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool {
        match self {
            Self::MaintenanceProgress(point) => yugabyte_maintenance_matches(point, context, result),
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

    fn maintenance_progress_entry(&self) -> culprit_model::Result<crate::MaintenanceProgressEntry> {
        use culprit_model::{Error, locate_error, t};
        let row = self
            .maintenance_point()
            .ok_or_else(|| locate_error!(Error::invalid(t!("view.maintenance_progress.invalid"))))?;
        let key = row.key()?;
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

fn set_singleton(
    snapshot: &mut Snapshot,
    source: &str,
    scope: MeasurementScope,
    matches_variant: impl Fn(&YugabyteFact<MaintenanceProgressSnapshot>) -> bool,
    fact: Option<YugabyteFact<MaintenanceProgressSnapshot>>,
) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Yugabyte(f)) if matches_variant(f)));
    if let Some(fact) = fact {
        snapshot.observations.push(Observation::new(
            source,
            scope,
            ObservationBody::Engine(EngineFact::Yugabyte(fact)),
        ));
    }
}

pub fn activity_history(snapshot: &Snapshot) -> Option<&ActivityHistory> {
    snapshot.activity_history()
}

impl Snapshot {
    pub(crate) fn activity_history(&self) -> Option<&ActivityHistory> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::ActivityHistory(v))) => Some(v.as_ref()),
            _ => None,
        })
    }
}

pub fn activity_history_mut(snapshot: &mut Snapshot) -> Option<&mut ActivityHistory> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::ActivityHistory(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_activity_history(snapshot: &mut Snapshot, value: Option<ActivityHistory>) {
    set_singleton(
        snapshot,
        source_id::DOCDB_ACTIVITY_HISTORY,
        MeasurementScope::Database,
        |f| matches!(f, YugabyteFact::ActivityHistory(_)),
        value.map(|v| YugabyteFact::ActivityHistory(Box::new(v))),
    );
}

pub fn termination_history(snapshot: &Snapshot) -> Option<&TerminationHistory> {
    snapshot.termination_history()
}

impl Snapshot {
    pub(crate) fn termination_history(&self) -> Option<&TerminationHistory> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::TerminationHistory(v))) => Some(v.as_ref()),
            _ => None,
        })
    }
}

pub fn termination_history_mut(snapshot: &mut Snapshot) -> Option<&mut TerminationHistory> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::TerminationHistory(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_termination_history(snapshot: &mut Snapshot, value: Option<TerminationHistory>) {
    set_singleton(
        snapshot,
        source_id::DOCDB_TERMINATIONS,
        MeasurementScope::Server,
        |f| matches!(f, YugabyteFact::TerminationHistory(_)),
        value.map(|v| YugabyteFact::TerminationHistory(Box::new(v))),
    );
}

pub fn node_resources(snapshot: &Snapshot) -> Option<&NodeResources> {
    snapshot.node_resources()
}

impl Snapshot {
    pub(crate) fn node_resources(&self) -> Option<&NodeResources> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::NodeResources(v))) => Some(v.as_ref()),
            _ => None,
        })
    }
}

pub fn node_resources_mut(snapshot: &mut Snapshot) -> Option<&mut NodeResources> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::NodeResources(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_node_resources(snapshot: &mut Snapshot, value: Option<NodeResources>) {
    set_singleton(
        snapshot,
        source_id::DOCDB_NODE_RESOURCES,
        MeasurementScope::Server,
        |f| matches!(f, YugabyteFact::NodeResources(_)),
        value.map(|v| YugabyteFact::NodeResources(Box::new(v))),
    );
}

pub fn maintenance_progress_read(snapshot: &Snapshot) -> Option<&MaintenanceProgressSnapshot> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::MaintenanceProgressRead(v))) => Some(v.as_ref()),
        _ => None,
    })
}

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

impl super::MaintenanceLimitations for YugabyteFact<MaintenanceProgressSnapshot> {
    fn collect_limitations<'a>(facts: impl IntoIterator<Item = &'a Self>, limitations: &mut Vec<String>)
    where
        Self: 'a,
    {
        Self::collect_maintenance_limitations(facts, limitations);
    }
}
