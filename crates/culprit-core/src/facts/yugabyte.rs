//! YugabyteDB native facts (`YugabyteFact`).

use crate::facts::NativeSlot;
use crate::facts::required::RequiredAnswers;
use crate::facts::singleton::{is_maintenance, snapshot_field};
use crate::redact::SourceLabels;
use crate::telemetry::publication::PreparedNative;
use culprit_model::MeasurementScope;
use culprit_model::Result;
use culprit_model::{DatabaseIdentity, GrammarProfile, SensitiveKind, StampLookup};
use culprit_protocol::{DefinitionFields, ObservedSourceId, redact::FactShareDisposition};
use culprit_yugabyte_knowledge::evidence::YsqlTerminationObservation;
use std::mem::discriminant;

use culprit_model::identity::NativeIdentity;

use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{ObservationBody, SnapshotDraft as Snapshot};
use culprit_model::waits::ActivityHistory;
use culprit_yugabyte_portable::reports::{NodeResources, TerminationHistory};

use culprit_yugabyte_knowledge::evidence::YugabyteFact;

impl From<YugabyteFact<MaintenanceProgressSnapshot>> for EngineFact {
    fn from(fact: YugabyteFact<MaintenanceProgressSnapshot>) -> Self {
        Self::Yugabyte(fact)
    }
}

impl ObservationBody {
    pub(crate) fn terminated_query(&self) -> Option<&YsqlTerminationObservation> {
        let Self::Engine(EngineFact::Yugabyte(YugabyteFact::Termination(point))) = self else { return None };
        Some(point)
    }
}

impl RequiredAnswers for YugabyteFact<MaintenanceProgressSnapshot> {
    fn snapshot_slot(&self) -> Option<(NativeSlot, (&str, MeasurementScope))> {
        Some((NativeSlot::Yugabyte(discriminant(self)), self.singleton_envelope(|read| &read.source)?))
    }

    fn redact_sample(&mut self, _: &GrammarProfile) {
        match self {
            // Names, IDs, states, clocks and counts.
            Self::Termination(_) | Self::MaintenanceProgress(_) => {}
            // Whole reads belong to a scan. The archive takes their rows one by one.
            Self::ActivityHistory(_)
            | Self::TerminationHistory(_)
            | Self::NodeResources(_)
            | Self::MaintenanceProgressRead(_) => {}
        }
    }

    fn record_definitions<'a>(&'a self, _: &mut DefinitionFields<'a, '_>) {}

    fn prepare_publication(&self, _: &mut PreparedNative) -> Result<()> {
        Ok(())
    }

    fn withdraw_for_sharing(&mut self, _: &StampLookup<'_>) -> FactShareDisposition {
        self.snapshot_disposition()
    }

    fn redact_for_sharing(
        &mut self,
        grammar: &GrammarProfile,
        _: &DatabaseIdentity,
        _: &mut ObservedSourceId,
        _: &mut SourceLabels<'_, '_>,
        lookup: &StampLookup<'_>,
    ) -> FactShareDisposition {
        self.redact_presentation(grammar, lookup);
        FactShareDisposition::Keep
    }

    fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str)) {
        self.visit_sensitive(visit);
    }
}

// The shared host owns the authenticated description and retained row population.
pub(super) trait YugabyteEnvelope {
    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool;
    fn redact_maintenance_statement(&mut self, redact_fn: &dyn Fn(&mut NativeIdentity));
    fn maintenance_statement(&self) -> Option<&NativeIdentity>;
}

impl YugabyteEnvelope for YugabyteFact<MaintenanceProgressSnapshot> {
    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::Termination(point) => source.observation.snapshot().is_some_and(|snapshot| {
                point.fits_capture(&source.target, &source.partition, &source.source, snapshot)
            }),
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
    owner: culprit_model::Engine,
    read: culprit_yugabyte_knowledge::interactive::YsqlSessions,
) -> crate::LiveState {
    let waits = read.locks.into_iter().map(|lock| lock.map_native(|never| match never {})).collect::<Vec<_>>();
    let blocking = crate::blocking::analyze_in(owner.spec(), &read.sessions, &waits, &read.unresolved_owners);
    crate::LiveState {
        idle_in_transaction: Vec::new(),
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
    read.into_query_progress(bind_plan)
}

pub use culprit_yugabyte_knowledge::cluster_waits::{ClusterWaitsData, ClusterWaitsSource};

/// Extract YugabyteDB cluster waits (`NodeResources`, `TerminationHistory`, and activity gaps) from an admitted snapshot.
pub fn cluster_waits<'a>(snapshot: &crate::ResolvedSnapshot<'a>) -> ClusterWaitsData<'a> {
    if snapshot.engine().id() != culprit_yugabyte_portable::ID {
        return ClusterWaitsData::empty();
    }
    let wire = snapshot.wire();
    ClusterWaitsData {
        nodes: ClusterWaitsSource::select(
            node_resources(wire),
            wire.source_problem(&[crate::source_id::DOCDB_NODE_RESOURCES]),
        ),
        terminations: ClusterWaitsSource::select(
            termination_history(wire),
            wire.source_problem(&[crate::source_id::DOCDB_TERMINATIONS]),
        ),
        activity_unavailable: wire.source_problem(&[crate::source_id::DOCDB_ACTIVITY_HISTORY]),
    }
}
