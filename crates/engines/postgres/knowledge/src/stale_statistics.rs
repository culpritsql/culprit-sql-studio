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
    let maintenance = Autovacuum::new(options(table), settings);
    let trigger = maintenance.analyze_trigger(rows).map_or(0.0, |trigger| trigger * 2.0);
    if modifications < (rows * 0.2).max(10_000.0).max(trigger) {
        return None;
    }
    Some(StaleStatistics {
        schema: table.schema.clone(),
        table: table.name.clone(),
        rows,
        modifications,
        threshold_assumed: maintenance.assumes_analyze_trigger(),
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

    /// A server may let more rows change than PostgreSQL's defaults do, and only its settings say so.
    #[test]
    fn a_threshold_that_nobody_read_is_an_assumed_one() {
        let table: TableStat = serde_json::from_value(serde_json::json!({
            "schema":"shop","name":"orders","has_primary_key":true,"rows":100_000.0,
            "modifications_since_analyze":60_000.0
        }))
        .unwrap();
        let set = |name: &str, value: &str| Setting {
            name: name.into(),
            value: value.into(),
            default_value: None,
            scope: "server".into(),
        };
        let threshold = set("autovacuum_analyze_threshold", "50");
        let judged = |settings: &[Setting]| stale_table(&table, settings).map(|found| found.threshold_assumed);
        assert_eq!(judged(&[threshold.clone(), set("autovacuum_analyze_scale_factor", "0.1")]), Some(false));
        assert_eq!(judged(&[threshold.clone(), set("autovacuum_analyze_scale_factor", "0.5")]), None);
        assert_eq!(judged(&[threshold]), Some(true));
        assert_eq!(judged(&[set("autovacuum", "off")]), Some(false), "no threshold applies");
    }
}
