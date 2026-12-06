//! Native reads that can run under a source-issued safety profile.

use crate::paged_capture::MysqlSnapshotKind;
use culprit_protocol::CollectionBudget;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProfiledRead {
    Activity,
    DeadlockHistory,
    Settings,
    Blocking,
    MetadataLocks,
    CurrentRequestWork,
}

#[derive(Clone, Copy)]
pub enum ReadKind {
    Activity,
    Blocking,
    MetadataLocks,
    DeadlockHistory,
    RuntimeDistributions,
    NativeFailures,
    Jobs,
    SessionMemory,
    GroupReplication,
    Galera,
    ThreadPool,
    CurrentRequestWork,
    Snapshot(MysqlSnapshotKind),
}

impl ReadKind {
    pub fn profile(self, id: &str) -> Option<ProfiledRead> {
        Some(match (id, self) {
            ("mysql.activity", Self::Activity) => ProfiledRead::Activity,
            ("mysql.deadlock-history", Self::DeadlockHistory) => ProfiledRead::DeadlockHistory,
            ("mysql.settings", Self::Snapshot(MysqlSnapshotKind::Settings)) => ProfiledRead::Settings,
            ("mysql.blocking", Self::Blocking) => ProfiledRead::Blocking,
            ("mysql.metadata-lock-context", Self::MetadataLocks) => ProfiledRead::MetadataLocks,
            ("mysql.current-request-work", Self::CurrentRequestWork) => ProfiledRead::CurrentRequestWork,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReadPurpose {
    Baseline,
    Investigation,
}

pub struct ReadDeclaration {
    pub id: &'static str,
    pub version: u32,
    pub purpose: ReadPurpose,
    pub kind: ReadKind,
    pub budget: CollectionBudget,
}
