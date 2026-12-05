//! One original Operational owner is shared by local report families and typed scan-attachment results.
use culprit_core::{LocalSnapshotReport, telemetry::CapturedOperationalRead};

#[derive(Debug)]
pub struct LocalOperationalCapture {
    pub(super) connection: String,
    pub(super) read: Box<CapturedOperationalRead>,
    pub(super) collected_from: String,
    pub(super) collected_until: String,
    pub(super) bytes_read: u64,
}
impl LocalOperationalCapture {
    /// Exact journal association, never a database name or endpoint inference.
    pub fn connection(&self) -> &str {
        &self.connection
    }
    pub fn read(&self) -> &CapturedOperationalRead {
        &self.read
    }
    pub fn into_read(self) -> Box<CapturedOperationalRead> {
        self.read
    }
    /// Original client acquisition clocks; native observations retain their own independent bounds.
    pub fn collected_from(&self) -> &str {
        &self.collected_from
    }
    pub fn collected_until(&self) -> &str {
        &self.collected_until
    }
    /// Verified local file bytes, not native physical I/O or CPU work.
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
}

#[derive(Debug)]
pub struct LocalSnapshotAnalysis {
    pub(super) original: LocalOperationalCapture,
    pub(super) report: LocalSnapshotReport,
    pub(super) job_section: Option<culprit_model::JobsSection<culprit_model::JobEntryRow>>,
}
impl LocalSnapshotAnalysis {
    pub(crate) fn into_read(self) -> Box<CapturedOperationalRead> {
        self.original.into_read()
    }

    pub fn original(&self) -> &LocalOperationalCapture {
        &self.original
    }
    pub fn job_section(&self) -> Option<&culprit_model::JobsSection<culprit_model::JobEntryRow>> {
        self.job_section.as_ref()
    }

    pub fn report(&self) -> &LocalSnapshotReport {
        &self.report
    }
}
