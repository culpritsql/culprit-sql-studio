use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// How far back a set of numbers reaches. The UI states it next to every figure.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum WaitScope {
    /// The scan's window (Query Store intervals).
    Window,
    /// Running totals since the server started (or its statistics were reset).
    SinceStartup,
    /// Sampled observations, taken live or retained independently in an activity-history buffer.
    Sampled,
    /// Statement timing totals (PostgreSQL's per-statement I/O timing), since statistics were reset.
    Statements,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum SignalScope {
    /// Measured when the scan ran.
    Now,
    /// Averaged since the server started or its statistics were reset (see `Pressure::uptime_hours`).
    SinceStartup,
    /// Recorded cumulative counters or their ratios, without an established observation lifetime.
    Cumulative,
    /// Over a short sample.
    Sampled,
    /// Over the last hour (Azure SQL Database keeps its own resource figures for about that long).
    LastHour,
    /// Compilation totals for the query entries Query Store still retains; not the runtime window or server uptime.
    QueryHistory,
    /// Measurements in the selected scan window, where the source has enough history to cover it.
    Window,
}
