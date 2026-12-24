//! A statistic is stale only once it exceeds the source's update threshold.

use culprit_check_kit::statistics::{StaleStatistics, StatisticsAssessment, StatisticsCatalog};
use culprit_model::catalog::{Setting, StatisticsInfo};
use std::collections::HashMap;

pub fn assess(catalog: StatisticsCatalog<'_>) -> StatisticsAssessment {
    let setting = |name| Setting::named(catalog.settings, name).map(|row| row.value.trim());
    let automatic_updates = crate::catalog::settings::SettingsCatalog::Database
        .switch(catalog.settings, "is_auto_update_stats_on")
        != Some(false);
    let level = setting("compatibility_level").and_then(|value| value.parse().ok());
    let stale = stale_statistics(catalog.statistics, level, |schema, table| {
        catalog
            .tables
            .iter()
            .find(|row| row.schema.eq_ignore_ascii_case(schema) && row.name.eq_ignore_ascii_case(table))
            .and_then(|row| row.rows)
    });
    StatisticsAssessment { automatic_updates, stale }
}

fn update_threshold(level: Option<u32>, rows: f64) -> f64 {
    let classic = 500.0 + 0.2 * rows;
    if level.is_none_or(|level| level >= 130) { classic.min((1000.0 * rows).sqrt()) } else { classic }
}

fn stale_statistics(
    statistics: &[StatisticsInfo],
    level: Option<u32>,
    table_rows: impl Fn(&str, &str) -> Option<f64>,
) -> Vec<StaleStatistics> {
    let mut out: Vec<StaleStatistics> = Vec::new();
    let mut positions = HashMap::new();
    for s in statistics {
        let (Some(stat_rows), Some(mods)) = (s.rows, s.modifications) else {
            continue;
        };
        let table_rows = table_rows(&s.schema, &s.table).unwrap_or(0.0);
        let rows = stat_rows.max(table_rows);
        let threshold = (rows * 0.2).max(1000.0).max(update_threshold(level, rows));
        if rows < 10_000.0 || mods < threshold {
            continue;
        }
        let index = *positions.entry((&s.schema, &s.table)).or_insert_with(|| {
            out.push(StaleStatistics {
                schema: s.schema.clone(),
                table: s.table.clone(),
                rows,
                modifications: mods,
                threshold_assumed: level.is_none(),
                last_updated: s.last_updated.clone(),
                names: Vec::new(),
                each: Vec::new(),
            });
            out.len() - 1
        });
        let reading = &mut out[index];
        // The count, timestamp and denominator must describe the same statistic.
        if mods > reading.modifications {
            reading.rows = rows;
            reading.modifications = mods;
            reading.last_updated = s.last_updated.clone();
        }
        reading.names.push(s.name.clone());
        reading.each.push((s.name.clone(), mods, s.last_updated.clone()));
    }
    for reading in &mut out {
        reading.each.sort_by(|a, b| b.1.total_cmp(&a.1));
    }
    out
}
