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

/// What a server can have too little of. A check of the load measures these, and a read says which of them it adds to.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum LimitedResource {
    Cpu,
    /// Of the whole server or of the process that serves it.
    ServerMemory,
    Workers,
    DataReads,
    LogWrites,
    /// The memory that a statement asks for before it starts.
    MemoryGrants,
}

/// One load that a check of a source measures: how much of this resource its owner uses.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct MeasuredLoad {
    pub scope: MeasurementScope,
    pub resource: LimitedResource,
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
