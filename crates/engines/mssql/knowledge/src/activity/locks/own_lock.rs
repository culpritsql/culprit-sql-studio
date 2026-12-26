//! What SQL Server recorded about the lock that a request waits for: the session in front of it, or the locked object.
use super::{MssqlActivityLock, MssqlObjectLockResource};
use culprit_check_kit::lock_advice::{OwnLockResource, QueueSubject};
use culprit_model::{ActivityKey, blocking::OutputBlockingIssue, disclosure::SqlDisclosure, message, without_secrets};
use culprit_protocol::{
    ActivityWaitOwner,
    activity::{ActivityLock, LockWait},
    blocking::{
        output::{OutputLock, OutputPoint},
        own_lock::{LockQuestion, LockRead, OwnLock},
        queue::{QueueLock, QueuePoint},
    },
};
use serde_json::{Value, json};

impl ActivityLock for MssqlActivityLock {
    fn is_valid_for_lock<Native>(&self, key: &ActivityKey, lock: &LockWait<Native>) -> bool {
        match self {
            Self::BlockingSession(point) => point.matches_lock(key, lock),
            Self::Object(point) => point.matches_lock(key, lock),
        }
    }
}

impl QueueLock for MssqlActivityLock {
    type Resource = MssqlObjectLockResource;

    fn queue_point(&self) -> Option<QueuePoint<MssqlObjectLockResource>> {
        match self {
            Self::BlockingSession(_) => None,
            Self::Object(point) => Some(point.queue_point()),
        }
    }
}

impl OutputLock for MssqlActivityLock {
    type Relation = MssqlObjectLockResource;

    fn output_for(
        &self,
        owner: &ActivityWaitOwner,
    ) -> Result<Option<OutputPoint<'_, MssqlObjectLockResource>>, OutputBlockingIssue> {
        Ok(match self {
            Self::BlockingSession(point) => point.output_for(owner),
            Self::Object(_) => None,
        })
    }
}

impl OwnLock for MssqlActivityLock {
    fn waiter(&self) -> &ActivityKey {
        match self {
            Self::BlockingSession(point) => &point.waiter,
            Self::Object(point) => &point.waiter,
        }
    }

    fn fits_read(&self, read: &LockRead<'_>) -> bool {
        read.target.engine() == crate::ID
            && read.question == LockQuestion::WhoBlocksWhom
            && match self {
                Self::BlockingSession(point) => point.observed_within(&read.bounds),
                Self::Object(point) => point.fits_focus(read.statement, &read.bounds),
            }
    }
}

impl OwnLockResource for MssqlObjectLockResource {
    fn subject(&self) -> QueueSubject<'_> {
        QueueSubject::Proven(message!(
            "core.engines.mssql.locked_object",
            database = &self.database_id.to_string(),
            object = &self.associated_entity_id
        ))
    }

    fn redacted(&self, policy: SqlDisclosure) -> Value {
        json!({
            "resource_type": self.resource_type,
            "subtype": self.subtype,
            "database_id": Value::Null,
            "description": self.description.as_deref().map(|value| policy.opaque(value)),
            "associated_entity_id": without_secrets(&self.associated_entity_id),
            "lock_partition": self.lock_partition,
            "created_without_offset": self.created_without_offset,
        })
    }
}
