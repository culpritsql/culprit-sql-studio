//! A local Settings original explained by the engine that declares its saved report.
use culprit_core::{EngineReport, telemetry::CapturedPoolSettingsRead};

#[cfg(feature = "collector")]
pub(crate) type SettingsRead = CapturedPoolSettingsRead;

#[derive(Debug)]
pub struct LocalOwnSettings {
    pub(super) connection: String,
    pub(super) read: Box<CapturedPoolSettingsRead>,
    pub(super) report: Box<EngineReport>,
    pub(super) collected_from: String,
    pub(super) collected_until: String,
    pub(super) bytes_read: u64,
}

impl LocalOwnSettings {
    pub fn connection(&self) -> &str {
        &self.connection
    }
    pub fn read(&self) -> &CapturedPoolSettingsRead {
        &self.read
    }
    pub fn into_read(self) -> Box<CapturedPoolSettingsRead> {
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
