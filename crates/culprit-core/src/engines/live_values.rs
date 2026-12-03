use serde::{Deserialize, Serialize};
use ts_rs::TS;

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

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum WaitSampling {
    Sessions,
    Counters,
}
