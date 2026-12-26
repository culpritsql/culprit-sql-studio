//! YugabyteDB native facts (`YugabyteFact`).

use crate::SnapshotDraft as Snapshot;
use culprit_model::waits::ActivityHistory;
/// The facts of a scan, by the names that YugabyteDB gives them.
pub use culprit_yugabyte_knowledge::evidence::scan;
use culprit_yugabyte_knowledge::{
    catalog_scan::{DocdbIndex, DocdbTable},
    statement_metrics::DocdbStatementMetrics,
};

impl Snapshot {
    pub(crate) fn activity_history(&self) -> Option<&ActivityHistory> {
        scan::activity_history(self)
    }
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
            scan::node_resources(wire),
            wire.source_problem(&[culprit_yugabyte_knowledge::scan_sources::NODE_RESOURCES.name]),
        ),
        terminations: ClusterWaitsSource::select(
            scan::termination_history(wire),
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
