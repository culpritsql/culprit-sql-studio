//! Bind the native lock enum to the portable queue proof. Ticket-only metadata stays with its own owner.
use super::{Deserialize, Serialize, TS};
use crate::telemetry::{ActivityFrameEvidence, MetadataLockContextReceipt};
use culprit_checks::views::focused_blocking::metadata_queue::{QueueResource, QueueTarget};
use culprit_model::Result;
use culprit_mssql::activity::locks::MssqlObjectLockResource;
use culprit_mysql_knowledge::metadata_locks::queue::{self, MetadataQueueCandidate};
use culprit_postgres_knowledge::secondary_recovery::PostgresRelationLockTag;
use culprit_protocol::blocking::queue::{self as proof, QueueLock, QueuePoint};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", content = "native", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum MetadataQueueResource {
    PostgresRelation(PostgresRelationLockTag),
    MssqlObject(MssqlObjectLockResource),
}

pub type MetadataQueueCascade = proof::MetadataQueueCascade<MetadataQueueResource>;
pub type MetadataQueueEvidence = proof::MetadataQueueEvidence<MetadataQueueResource, MetadataQueueCandidate>;

impl From<PostgresRelationLockTag> for MetadataQueueResource {
    fn from(value: PostgresRelationLockTag) -> Self {
        Self::PostgresRelation(value)
    }
}
impl From<MssqlObjectLockResource> for MetadataQueueResource {
    fn from(value: MssqlObjectLockResource) -> Self {
        Self::MssqlObject(value)
    }
}

impl QueueLock for super::NativeLockEvidence {
    type Resource = MetadataQueueResource;
    fn queue_point(&self) -> Option<QueuePoint<Self::Resource>> {
        match self {
            Self::Postgres(point) => Some(point.queue_point()),
            Self::MssqlObject(point) => Some(point.queue_point()),
            Self::MssqlBlockingSession(_) | Self::MysqlMetadata(_) => None,
        }
    }
}

pub fn metadata_queue(frame: &ActivityFrameEvidence<'_>) -> Result<MetadataQueueEvidence> {
    let point = frame.blocking_frame();
    let Some((_, _, header)) = frame.source().metadata_lock_context() else {
        return culprit_checks::blocking::metadata_queue(&point);
    };
    if !header.accepts_frame(frame) {
        return Err(culprit_model::error_detail::CollectionStop::InvalidPage.error());
    }
    queue::explain(
        header.point(frame),
        header.request.request_end,
        frame.read_complete(),
        frame.is_qualified() && frame.context().has_qualified_local_owner(),
        point.index,
        point.scope_id,
    )
}

impl QueueResource for MetadataQueueResource {
    fn target(&self) -> QueueTarget<'_> {
        match self {
            Self::PostgresRelation(tag) => {
                QueueTarget::Relation { database: &tag.database_oid, relation: &tag.relation_oid }
            }
            Self::MssqlObject(tag) => {
                QueueTarget::Object { database: tag.database_id, object: &tag.associated_entity_id }
            }
        }
    }
}

impl MetadataQueueResource {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::PostgresRelation(_) => Some(crate::engines::admission_ids::POSTGRES),
            Self::MssqlObject(_) => Some(crate::engines::admission_ids::MSSQL),
        }
    }
}
