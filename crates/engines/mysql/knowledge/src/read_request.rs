//! Native reads that can run under a source-issued safety profile.

use crate::{blocking_capture::BlockingDetail, paged_capture::MysqlSnapshotKind, resource_discovery::InstanceRead};
use culprit_model::{Result, SharedResourceIdentity};
use culprit_protocol::{
    CollectionBudget, LocalResourceReadScope,
    request_work::{NativeRequestOrigin, RequestOrigin},
};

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

/// One host-admitted acquisition. The host retains the original request and receipt for publication.
pub enum CaptureSelection {
    Activity,
    DeadlockHistory { from: String, until: String },
    Blocking(Box<BlockingRequest>),
    CurrentRequestWork(Box<NativeRequestOrigin>),
    RuntimeDistributions,
    Jobs,
    Instance { identity: SharedResourceIdentity, read: InstanceRead },
    Paged(MysqlSnapshotKind),
}

pub struct BlockingRequest {
    pub original: NativeRequestOrigin,
    pub execution: Option<LocalResourceReadScope>,
    pub detail: BlockingDetail,
}

pub fn mysql_session_id(value: &str) -> Result<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|id| *id > 0 && *id <= u64::from(u32::MAX) && id.to_string() == value)
        .ok_or_else(crate::invalid)
}

pub fn native_thread(origin: RequestOrigin<'_>) -> Result<u64> {
    let generation = &origin.actor.session.generation;
    generation.parse::<u64>().ok().filter(|id| *id > 0 && id.to_string() == *generation).ok_or_else(crate::invalid)
}

pub fn accepts_blocking_origin(origin: RequestOrigin<'_>) -> bool {
    let Some(request) = origin.actor.request.as_ref() else { return false };
    let canonical = |value: &str| value.parse::<u64>().is_ok_and(|number| number.to_string() == value);
    origin.target.engine() == crate::ID
        && mysql_session_id(&origin.actor.session.id).is_ok()
        && native_thread(origin).is_ok()
        && canonical(&request.id)
        && canonical(&request.generation)
        && crate::activity::activity_statement_identity(&origin.actor.session, request).as_ref()
            == Some(origin.statement_identity)
}
