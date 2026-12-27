//! One whole history that a server keeps itself, from the machine that holds its capture. It stays independent of when it
//! was read and of a later scan.
use culprit_core::{EngineReport, telemetry::CapturedHistoryRead};

#[derive(Debug)]
pub struct LocalOwnHistory {
    pub(super) connection: String,
    pub(super) read: Box<CapturedHistoryRead>,
    pub(super) report: Box<EngineReport>,
    pub(super) collected_from: String,
    pub(super) collected_until: String,
    pub(super) bytes_read: u64,
}

impl LocalOwnHistory {
    pub fn connection(&self) -> &str {
        &self.connection
    }
    pub fn read(&self) -> &CapturedHistoryRead {
        &self.read
    }
    pub fn into_read(self) -> Box<CapturedHistoryRead> {
        self.read
    }
    pub fn report(&self) -> &EngineReport {
        &self.report
    }
    pub fn collected_from(&self) -> &str {
        &self.collected_from
    }
    pub fn collected_until(&self) -> &str {
        &self.collected_until
    }
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
}
