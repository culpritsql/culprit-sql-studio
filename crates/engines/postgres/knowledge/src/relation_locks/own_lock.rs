//! What PostgreSQL recorded about the relation lock that a request waits for.
use super::PostgresLockPoint;
use crate::secondary_recovery::PostgresRelationLockTag;
use culprit_check_kit::lock_advice::{OwnLockResource, QueueSubject};
use culprit_model::{ActivityKey, blocking::OutputBlockingIssue, disclosure::SqlDisclosure, message, without_secrets};
use culprit_protocol::{
    activity::{ActivityLock, ActivityWaitOwner, LockWait, NativeRelationLockEdge},
    blocking::{
        output::{OutputBlockingDependency, OutputLock, OutputPoint},
        own_lock::{LockQuestion, LockRead, OwnLock},
        queue::{QueueEdge, QueueLock, QueuePoint},
    },
};
use serde_json::{Value, json};

impl ActivityLock for PostgresLockPoint {
    fn is_valid_for_lock<Native>(&self, key: &ActivityKey, lock: &LockWait<Native>) -> bool {
        self.is_valid_for(key)
            && self.requested_mode.as_ref().is_none_or(|requested| {
                lock.resource.as_deref() == Some("relation") && lock.mode.as_deref() == Some(requested.native())
            })
    }
}

impl QueueLock for PostgresLockPoint {
    type Resource = PostgresRelationLockTag;

    fn queue_point(&self) -> Option<QueuePoint<PostgresRelationLockTag>> {
        Some(QueuePoint {
            observed_at: self.observed_at.clone(),
            object_label: None,
            settled_at: None,
            participant_matches: self.waiter_matches && self.single_backend,
            unavailable_issue: None,
            resource: self.resource.clone(),
            requested_mode: self.requested_mode.as_ref().map(|mode| mode.native().into()),
            // The read has no limit that could hide a lock.
            snapshot_rows: self.snapshot_rows,
            snapshot_limit: self.snapshot_rows,
            snapshot_complete: true,
            blockers_complete: self.blockers_complete,
            blockers: self
                .blockers
                .iter()
                .map(|owner| QueueEdge {
                    actor: owner.actor.clone(),
                    native_owner: owner.owner(),
                    waiting_mode: owner.waiting_mode.as_ref().map(|mode| mode.native().into()),
                    conflicting_granted_modes: owner
                        .granted_modes
                        .iter()
                        .filter(|mode| {
                            self.requested_mode.as_ref().and_then(|wanted| wanted.conflicts_with(mode)) == Some(true)
                        })
                        .map(|mode| mode.native().into())
                        .collect(),
                    relation: self.edge(owner),
                })
                .collect(),
        })
    }
}

impl OutputLock for PostgresLockPoint {
    type Relation = PostgresRelationLockTag;
    fn output_for(
        &self,
        owner: &ActivityWaitOwner,
    ) -> Result<Option<OutputPoint<'_, PostgresRelationLockTag>>, OutputBlockingIssue> {
        if !self.waiter_matches || !self.single_backend || !self.blockers_complete {
            return Err(OutputBlockingIssue::LockEvidenceLimited);
        }
        let Some(blocker) = self.blockers.iter().find(|blocker| &blocker.owner() == owner) else {
            return Ok(None);
        };
        if !blocker.single_backend {
            return Err(OutputBlockingIssue::PointChanged);
        }
        let context = blocker.output_context.as_ref().ok_or(OutputBlockingIssue::OwnerContextMissing)?;
        let kind = match self.edge(blocker) {
            NativeRelationLockEdge::GrantedConflict => OutputBlockingDependency::GrantedRelation {
                resource: self.resource.clone().ok_or(OutputBlockingIssue::PointChanged)?,
                requested_mode: self.requested_mode.as_ref().ok_or(OutputBlockingIssue::PointChanged)?.native().into(),
                granted_modes: blocker.granted_modes.iter().map(|mode| mode.native().into()).collect(),
            },
            NativeRelationLockEdge::Unknown if blocker.waiting_mode.is_none() => {
                OutputBlockingDependency::NativeSession
            }
            _ => return Err(OutputBlockingIssue::PointChanged),
        };
        Ok(Some(OutputPoint { observed_at: &self.observed_at, owner: context, kind }))
    }
}

impl OwnLock for PostgresLockPoint {
    fn waiter(&self) -> &ActivityKey {
        &self.waiter
    }

    fn fits_read(&self, read: &LockRead<'_>) -> bool {
        read.target.engine() == crate::ID
            && read.question == LockQuestion::WhoBlocksWhom
            && read.bounds.contains(&self.observed_at)
    }
}

impl OwnLockResource for PostgresRelationLockTag {
    fn subject(&self) -> QueueSubject<'_> {
        QueueSubject::Proven(message!(
            "core.engines.postgres.locked_relation",
            database = &self.database_oid,
            relation = &self.relation_oid
        ))
    }

    fn redacted(&self, _: SqlDisclosure) -> Value {
        json!({
            "database_oid": without_secrets(&self.database_oid),
            "relation_oid": without_secrets(&self.relation_oid),
        })
    }
}
