use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum MeasurementScope {
    Database,
    Pool,
    Node,
    Cluster,
    Server,
    Session,
    File,
    Unknown,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CounterReading {
    pub at: String,
    pub count: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub reference: Option<crate::ScanReference>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum CounterUnit {
    Count,
    Ratio,
    Bytes,
    Pages { bytes_per_page: u32 },
    Picoseconds,
    Seconds,
    Milliseconds,
    Kibibytes,
    Unknown,
}
