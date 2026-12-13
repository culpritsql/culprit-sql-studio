//! A focused native closure explains its own current frame separately from its original incident binding.

pub type BlockingReport = culprit_protocol::reports::blocking::BlockingReport<
    crate::blocking::NativeLockEvidence,
    crate::MaintenanceProgressEntry,
    MetadataQueueReport,
    OutputBlockingReport,
>;

pub type MetadataQueueReport = culprit_protocol::reports::blocking::MetadataQueueReport<
    crate::blocking::MetadataQueueResource,
    culprit_mysql_knowledge::metadata_locks::queue::MetadataQueueCandidate,
>;
pub type OutputBlockingReport = culprit_protocol::reports::blocking::OutputBlockingReport<
    culprit_postgres_knowledge::secondary_recovery::PostgresRelationLockTag,
>;
