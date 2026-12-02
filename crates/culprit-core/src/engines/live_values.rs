use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(feature = "telemetry")]
use crate::model::ServerInfo;

/// How Live labels an already qualified native actor. This formats an identity; it does not discover one.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum SessionIdFormat {
    NativeId,
    NativeIdAndGeneration,
}

#[cfg(feature = "telemetry")]
impl SessionIdFormat {
    pub fn display(self, id: &str, generation: &str) -> String {
        match self {
            Self::NativeId => id.to_owned(),
            Self::NativeIdAndGeneration => format!("{id}/{generation}"),
        }
    }
}

/// Recorded clocks and server metadata used to describe the waits report's period.
#[cfg(feature = "telemetry")]
pub struct WaitReportPeriod<'a> {
    pub server: &'a ServerInfo,
    /// Normalized workload window, absent when there was no workload.
    pub workload_hours: Option<f64>,
    pub uptime_hours: Option<f64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum WaitSampling {
    Sessions,
    Counters,
}
