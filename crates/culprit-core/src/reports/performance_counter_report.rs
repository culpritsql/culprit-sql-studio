//! Exact native counter inputs remain informational and independently scoped, without inferred rates or owners.
use crate::{Metric, SourceState, telemetry::*};
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql::resources::performance::report::{
    PerformanceCounterAvailability, PerformanceCounterEntry, PerformanceCounterPopulation,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(fixed = crate::engines::mssql::ID)]
pub struct PerformanceCounterReport {
    pub population: PerformanceCounterPopulation,
    /// Exact original native population labels; never populated for shared _Total rows.
    pub native_database_id: Option<String>,
    pub database: Option<String>,
    pub context: Option<ObservationReadContext>,
    pub native_source: Option<StateSourceCoverage>,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub read_complete: Option<bool>,
    /// Source observations are aggregate sets, independently from the native DMV counter rows inside them.
    pub native_observations: Option<u32>,
    pub observed_observations: u32,
    pub native_counter_rows: Option<u32>,
    pub observed_counter_rows: u32,
    pub presented_counter_rows: u32,
    pub entries_limited: bool,
    pub fields_withheld: bool,
    /// Requested fields/instances without a retained value, never invented native rows or measured zeroes.
    pub missing_fields: Vec<Metric>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<PerformanceCounterEntry>,
    /// The existing shared fraction policy interprets only source-declared same-read pairs.
    pub ratios: Option<Box<crate::CounterRatioReport>>,
}
