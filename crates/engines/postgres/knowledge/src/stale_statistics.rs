//! Compare modifications with the admitted table's native maintenance trigger.

use crate::autovacuum::{Autovacuum, options};
use culprit_check_kit::statistics::{StaleStatistics, StatisticsAssessment, StatisticsCatalog};
use culprit_model::catalog::{Setting, TableStat};

pub fn assess(catalog: StatisticsCatalog<'_>) -> StatisticsAssessment {
    let stale = catalog.tables.iter().filter_map(|table| stale_table(table, catalog.settings)).collect();
    StatisticsAssessment { automatic_updates: false, stale }
}

fn stale_table(table: &TableStat, settings: &[Setting]) -> Option<StaleStatistics> {
    let rows = table.rows.filter(|rows| rows.is_finite() && *rows >= 10_000.0)?;
    let modifications = table.modifications_since_analyze.filter(|n| n.is_finite())?;
    let analyze_trigger = Autovacuum::new(options(table), settings).analyze_trigger(rows);
    let trigger = analyze_trigger.map_or(0.0, |trigger| trigger * 2.0);
    if modifications < (rows * 0.2).max(10_000.0).max(trigger) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_modification_count_cannot_establish_staleness() {
        let mut table: TableStat = serde_json::from_value(serde_json::json!({
            "schema":"shop","name":"orders","has_primary_key":true,"rows":100_000.0
        }))
        .unwrap();
        assert!(stale_table(&table, &[]).is_none());
        table.modifications_since_analyze = Some(25_000.0);
        assert_eq!(stale_table(&table, &[]).unwrap().modifications, 25_000.0);
    }
}
