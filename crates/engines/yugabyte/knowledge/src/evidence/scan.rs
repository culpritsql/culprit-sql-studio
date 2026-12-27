//! YugabyteDB's facts in a host's scan, each by its name. The host checks the envelope of every one of them.

use super::{
    YugabyteFact,
    rows::{FactIn, OwnRow},
};
use culprit_model::waits::ActivityHistory;
use culprit_protocol::{
    own_rows::HostSource,
    own_scan::{HostScan, RowOf, ScanFacts},
};
use culprit_yugabyte_portable::reports::{NodeResources, TerminationHistory};

/// The host's scan, as YugabyteDB sees it.
pub trait OwnScan: HostScan<Source: HostSource<Row: OwnRow>> + ScanFacts<FactIn<RowOf<Self>>> {}

impl<Scan> OwnScan for Scan where Scan: HostScan<Source: HostSource<Row: OwnRow>> + ScanFacts<FactIn<RowOf<Scan>>> {}

culprit_protocol::scan_places! {
    YugabyteFact in OwnScan;
    ActivityHistory(ActivityHistory) => activity_history,
        edit activity_history_mut, set set_activity_history(ActivityHistory);
    TerminationHistory(TerminationHistory) => termination_history,
        edit termination_history_mut, set set_termination_history(TerminationHistory);
    NodeResources(NodeResources) => node_resources, edit node_resources_mut, set set_node_resources(NodeResources);
}
