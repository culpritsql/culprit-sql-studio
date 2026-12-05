//! Qualified stale-statistics evidence, prior to workload attachment and wording.

#[derive(Clone, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StaleStatistics {
    pub schema: String,
    pub table: String,
    pub rows: f64,
    /// The most changes counted since any of its statistics was updated, and when that one was.
    pub modifications: f64,
    pub last_updated: Option<String>,
    pub names: Vec<String>,
    /// Each statistic past its threshold (SQL Server): its name, its changes and when it was last updated, the most
    /// changed first. Empty where the engine counts per table (PostgreSQL).
    pub each: Vec<(String, f64, Option<String>)>,
}
