//! YugabyteDB native facts (`YugabyteFact`).

use crate::facts::singleton::{is_maintenance, snapshot_field};
use culprit_yugabyte_knowledge::evidence::{TerminationSample, YsqlTerminationObservation};

use crate::SnapshotDraft as Snapshot;
use crate::facts::EngineFact;
use crate::telemetry::*;
use culprit_model::waits::ActivityHistory;
use culprit_yugabyte_portable::reports::{NodeResources, TerminationHistory};

use culprit_yugabyte_knowledge::evidence::YugabyteFact;
use culprit_yugabyte_knowledge::{
    catalog_scan::{DocdbIndex, DocdbTable},
    statement_metrics::DocdbStatementMetrics,
};

impl TerminationSample for crate::Observation {
    fn terminated_query(&self) -> Option<&YsqlTerminationObservation> {
        let EngineFact::Yugabyte(YugabyteFact::Termination(point)) = self.body.engine_fact()? else { return None };
        Some(point)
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

impl crate::TableStat {
    pub fn docdb(&self) -> Option<&DocdbTable> {
        self.own()
    }
}

impl crate::IndexStat {
    pub fn docdb(&self) -> Option<&DocdbIndex> {
        self.own()
    }

    pub fn docdb_mut(&mut self) -> Option<&mut DocdbIndex> {
        self.own_mut()
    }
}

impl crate::QueryCosts {
    pub fn docdb(&self) -> Option<&DocdbStatementMetrics> {
        self.own()
    }
}
