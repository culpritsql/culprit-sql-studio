//! Compare modifications with the admitted table's native maintenance trigger.

use crate::autovacuum::{Autovacuum, options};
use culprit_check_kit::statistics::{StaleStatistics, StatisticsAssessment, StatisticsCatalog};
use culprit_model::catalog::{Setting, TableStat};

pub fn assess(catalog: StatisticsCatalog<'_>) -> StatisticsAssessment {
    let stale = catalog.tables.iter().filter_map(|table| stale_table(table, catalog.settings)).collect();
    StatisticsAssessment { automatic_updates: false, stale }
}

fn stale_table(table: &TableStat, settings: &[Setting]) -> Option<StaleStatistics> {
    let rows = table.rows?;
    let modifications = table.modifications_since_analyze?;
    let analyze_trigger = Autovacuum::new(options(table), settings).analyze_trigger(rows);
    let trigger = analyze_trigger.map_or(0.0, |trigger| trigger * 2.0);
    if rows < 10_000.0 || modifications < (rows * 0.2).max(10_000.0).max(trigger) {
        return None;
    }
    Some(StaleStatistics {
        schema: table.schema.clone(),
        table: table.name.clone(),
        rows,
        modifications,
        last_updated: table.last_analyze.clone(),
        names: Vec::new(),
        each: Vec::new(),
    })
}
