//! What MySQL recorded about the metadata lock that a request waits for: who has a ticket, and no edge between them.
use super::{MysqlMetadataLockPoint, queue::MetadataQueueCandidate};
use culprit_check_kit::{
    lock_advice::{OwnLockResource, QueueSubject},
    presentation::activity::mask_activity_key,
};
use culprit_model::{
    ActivityKey,
    blocking::{MetadataQueueCandidateActor, OutputBlockingIssue},
    disclosure::SqlDisclosure,
    without_secrets,
};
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

impl ActivityLock for MysqlMetadataLockPoint {
    fn is_valid_for_lock<Native>(&self, key: &ActivityKey, lock: &LockWait<Native>) -> bool {
        self.is_valid_for(key) && lock.resource.as_deref() == Some("METADATA")
    }
}

/// The server lists the tickets and not who waits for whom. So one lock never proves a queue, and only the read of all of
/// them names candidates.
impl QueueLock for MysqlMetadataLockPoint {
    type Resource = MetadataQueueCandidate;

    fn queue_point(&self) -> Option<QueuePoint<MetadataQueueCandidate>> {
        None
    }
}

impl OutputLock for MysqlMetadataLockPoint {
    type Relation = MetadataQueueCandidate;

    fn output_for(
        &self,
        _: &ActivityWaitOwner,
    ) -> Result<Option<OutputPoint<'_, MetadataQueueCandidate>>, OutputBlockingIssue> {
        Ok(None)
    }
}

impl OwnLock for MysqlMetadataLockPoint {
    fn waiter(&self) -> &ActivityKey {
        &self.subject
    }

    /// Tickets belong to the selected native request, database and read bounds of the retained capture.
    fn fits_read(&self, read: &LockRead<'_>) -> bool {
        read.question == LockQuestion::OwnOfEngine
            && read.asked == &self.subject
            && read.bounds.contains(&self.observed_at)
            && read.bounds.contains(&self.settled_at)
            && read.target.database().is_some_and(|database| {
                database.engine == crate::ID
                    && self.tickets.iter().all(|ticket| ticket.resource.schema == database.database)
            })
    }
}

impl OwnLockResource for MetadataQueueCandidate {
    fn subject(&self) -> QueueSubject<'_> {
        QueueSubject::Ticket(self)
    }

    fn redacted(&self, _: SqlDisclosure) -> Value {
        let actors = |actors: &[MetadataQueueCandidateActor]| -> Vec<Value> { actors.iter().map(masked).collect() };
        json!({
            "key": without_secrets(&self.key),
            "observed_at": self.observed_at,
            "resource": {
                "object_type": self.resource.object_type,
                "schema": without_secrets(&self.resource.schema),
                "name": without_secrets(&self.resource.name),
            },
            "affected": mask_activity_key(&self.affected),
            "requested_mode": self.requested_mode,
            "pending_exclusive": actors(&self.pending_exclusive),
            "granted_holders": actors(&self.granted_holders),
        })
    }
}

fn masked(actor: &MetadataQueueCandidateActor) -> Value {
    json!({
        "actor": mask_activity_key(&actor.actor),
        "modes": actor.modes,
        "durations": actor.durations,
        "requesting_events": actor.requesting_events.iter().map(|event| without_secrets(event)).collect::<Vec<_>>(),
    })
}
