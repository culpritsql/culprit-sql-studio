//! YugabyteDB native facts (`YugabyteFact`).

use crate::facts::required::RequiredAnswers;
use crate::facts::singleton::{is_maintenance, snapshot_field};
use crate::redact::SourceLabels;
use crate::telemetry::publication::PreparedNative;
use culprit_model::MeasurementScope;
use culprit_model::Result;
use culprit_model::{DatabaseIdentity, GrammarProfile, redact::HiddenValues};
use culprit_protocol::{DefinitionFields, ObservedSourceId, redact::FactShareDisposition};
use culprit_yugabyte_knowledge::evidence::{TerminationSample, YsqlTerminationObservation};

use culprit_model::identity::NativeIdentity;

use crate::SnapshotDraft as Snapshot;
use crate::facts::EngineFact;
use crate::telemetry::*;
use culprit_model::waits::ActivityHistory;
use culprit_yugabyte_portable::reports::{NodeResources, TerminationHistory};

use culprit_yugabyte_knowledge::evidence::YugabyteFact;

impl TerminationSample for crate::Observation {
    fn terminated_query(&self) -> Option<&YsqlTerminationObservation> {
        let EngineFact::Yugabyte(YugabyteFact::Termination(point)) = self.body.engine_fact()? else { return None };
        Some(point)
    }
}

impl RequiredAnswers for YugabyteFact<MaintenanceProgressSnapshot> {
    fn snapshot_slot(&self) -> Option<(Option<&'static str>, (&str, MeasurementScope))> {
        Some((None, self.singleton_envelope(|read| &read.source)?))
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

    fn withdraw_for_sharing(&mut self, _: &mut HiddenValues) -> FactShareDisposition {
        self.snapshot_disposition()
    }

    fn redact_for_sharing(
        &mut self,
        grammar: &GrammarProfile,
        _: &DatabaseIdentity,
        _: &mut ObservedSourceId,
        _: &mut SourceLabels,
    ) -> FactShareDisposition {
        self.redact_presentation(grammar);
        FactShareDisposition::Keep
    }

    fn redact_maintenance_statement(&mut self, redact: &dyn Fn(&mut NativeIdentity)) {
        if let Self::MaintenanceProgress(point) = self
            && let Some(statement) = &mut point.statement
        {
            redact(statement);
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

snapshot_field!(Yugabyte, YugabyteFact::TerminationHistory(TerminationHistory) => termination_history,
    edit termination_history_mut,
    set set_termination_history(TerminationHistory)
);

snapshot_field!(Yugabyte, YugabyteFact::NodeResources(NodeResources) => node_resources,
    edit node_resources_mut,
    set set_node_resources(NodeResources)
);

snapshot_field!(Yugabyte, YugabyteFact::MaintenanceProgressRead(MaintenanceProgressSnapshot) => maintenance_progress_read,
    via is_maintenance
);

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
            wire.source_problem(&[culprit_yugabyte_knowledge::scan_sources::NODE_RESOURCES.name]),
        ),
        terminations: ClusterWaitsSource::select(
            termination_history(wire),
            wire.source_problem(&[culprit_yugabyte_knowledge::scan_sources::TERMINATIONS.name]),
        ),
        activity_unavailable: wire.source_problem(&[culprit_yugabyte_knowledge::scan_sources::ACTIVITY_HISTORY.name]),
    }
}
