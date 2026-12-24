//! Qualified stale-statistics evidence, prior to workload attachment and wording.

use culprit_model::catalog::{Setting, StatisticsInfo, TableStat};

/// Catalog observations from one admitted engine. Query plans never establish refresh thresholds.
pub struct StatisticsCatalog<'a> {
    pub tables: &'a [TableStat],
    pub statistics: &'a [StatisticsInfo],
    pub settings: &'a [Setting],
}

#[derive(Default)]
pub struct StatisticsAssessment {
    pub automatic_updates: bool,
    pub stale: Vec<StaleStatistics>,
}

#[derive(Clone, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StaleStatistics {
    pub schema: String,
    pub table: String,
    pub rows: f64,
    /// The most changes counted since any of its statistics was updated, and when that one was.
    pub modifications: f64,
    /// How many changes this server allows wasn't read. The engine's default took its place.
    pub threshold_assumed: bool,
    pub last_updated: Option<String>,
    pub names: Vec<String>,
    /// Each statistic past its threshold (SQL Server): its name, its changes and when it was last updated, the most
    /// changed first. Empty where the engine counts per table (PostgreSQL).
    pub each: Vec<(String, f64, Option<String>)>,
}
