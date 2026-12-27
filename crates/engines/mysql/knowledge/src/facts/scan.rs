//! MySQL's facts in a host's scan, each by its name. The host checks the envelope of every one of them.

use super::{
    MysqlFact,
    rows::{FactIn, OwnRow},
};
use crate::{
    galera::ClusterHealth, jobs::MysqlEventsSnapshot, native_failures::error_log::MysqlErrorLogSnapshot,
    session_memory::SessionMemorySnapshot,
};
use culprit_protocol::{
    own_rows::HostSource,
    own_scan::{HostScan, Place, RowOf, ScanFacts},
};

/// The host's scan, as MySQL sees it.
pub trait OwnScan: HostScan<Source: HostSource<Row: OwnRow>> + ScanFacts<FactIn<RowOf<Self>>> {}

impl<Scan> OwnScan for Scan where Scan: HostScan<Source: HostSource<Row: OwnRow>> + ScanFacts<FactIn<RowOf<Scan>>> {}

culprit_protocol::scan_places! {
    MysqlFact in OwnScan;
    ClusterHealth(ClusterHealth) => cluster_health, edit cluster_health_mut, set set_cluster_health(ClusterHealth);
    ErrorLog(MysqlErrorLogSnapshot) at Place::Failures => error_log, set set_error_log(MysqlErrorLogSnapshot);
    SessionMemorySnapshot(SessionMemorySnapshot) => session_memory, set set_session_memory(SessionMemorySnapshot);
}

/// What the event scheduler runs, and whether the read brought all of it.
pub fn scheduled_events<Scan: OwnScan>(scan: &Scan) -> Option<(&MysqlEventsSnapshot<RowOf<Scan>>, bool)> {
    match scan.place(Place::Jobs).ok()?? {
        MysqlFact::ScheduledEvents { snapshot, read_complete } => Some((snapshot, *read_complete)),
        _ => None,
    }
}
