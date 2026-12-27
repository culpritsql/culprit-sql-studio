//! A focused native closure explains its own current frame separately from its original incident binding.

pub type BlockingReport = culprit_protocol::reports::blocking::BlockingReport<
    crate::blocking::NativeLockEvidence,
    crate::MaintenanceProgressEntry,
    MetadataQueueReport,
    OutputBlockingReport,
>;

pub type MetadataQueueReport =
    culprit_protocol::reports::blocking::MetadataQueueReport<crate::blocking::NativeLockResource>;
pub type OutputBlockingReport =
    culprit_protocol::reports::blocking::OutputBlockingReport<crate::blocking::NativeLockResource>;
