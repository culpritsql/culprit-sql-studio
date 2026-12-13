//! Native reads that can run under a source-issued safety profile.

use crate::{
    blocking_capture::BlockingDetail, paged_capture::MysqlSnapshotKind, reads::capture::paged::Recipe,
    resource_discovery::InstanceRead,
};
use culprit_model::{Result, SharedResourceIdentity};
use culprit_protocol::{
    CollectionBudget, LocalResourceReadScope,
    request_work::{NativeRequestOrigin, RequestOrigin},
};

#[derive(Clone, Copy)]
pub enum ReadKind {
    Activity,
    Blocking,
    MetadataLocks,
    DeadlockHistory,
    RuntimeDistributions,
    Jobs,
    Instance(InstanceRead),
    CurrentRequestWork,
    Snapshot(Recipe),
}

impl ReadKind {
    pub fn is_settings(self) -> bool {
        matches!(self, Self::Snapshot(Recipe::Settings))
    }

    pub fn profile(self, id: &str) -> bool {
        matches!(
            (id, self),
            ("mysql.activity", Self::Activity)
                | ("mysql.deadlock-history", Self::DeadlockHistory)
                | ("mysql.settings", Self::Snapshot(Recipe::Settings))
                | ("mysql.blocking", Self::Blocking)
                | ("mysql.metadata-lock-context", Self::MetadataLocks)
                | ("mysql.current-request-work", Self::CurrentRequestWork)
        )
    }
}

pub struct ReadDeclaration {
    pub id: &'static str,
    pub version: u32,
    pub purpose: culprit_protocol::RecipePurpose,
    pub kind: ReadKind,
    pub budget: CollectionBudget,
}

impl ReadDeclaration {
    pub fn capture_budget(&self, requested: &CollectionBudget) -> Result<CollectionBudget> {
        let admitted = requested.intersection(&self.budget);
        admitted.validate()?;
        Ok(match self.kind {
            ReadKind::Activity
            | ReadKind::Blocking
            | ReadKind::MetadataLocks
            | ReadKind::DeadlockHistory
            | ReadKind::CurrentRequestWork
            | ReadKind::Jobs => self.kind.clamp(&admitted),
            ReadKind::RuntimeDistributions | ReadKind::Instance(_) | ReadKind::Snapshot(_) => admitted,
        })
    }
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

impl CaptureSelection {
    pub fn permits_profile(&self) -> bool {
        matches!(
            self,
            Self::Activity
                | Self::DeadlockHistory { .. }
                | Self::Blocking(_)
                | Self::CurrentRequestWork(_)
                | Self::Paged(MysqlSnapshotKind::Settings)
        )
    }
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
