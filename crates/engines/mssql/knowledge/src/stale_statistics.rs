//! A statistic is stale only once it exceeds the source's update threshold.

use culprit_check_kit::statistics::StaleStatistics;
use culprit_model::catalog::StatisticsInfo;

pub fn automatic_updates(value: Option<&str>) -> bool {
    !value.is_some_and(|value| matches!(value.trim(), "0" | "false" | "False"))
}

fn update_threshold(level: Option<u32>, rows: f64) -> f64 {
    let classic = 500.0 + 0.2 * rows;
    if level.is_none_or(|level| level >= 130) { classic.min((1000.0 * rows).sqrt()) } else { classic }
}

pub fn assess(
    statistics: &[StatisticsInfo],
    level: Option<u32>,
    table_rows: impl Fn(&str, &str) -> Option<f64>,
) -> Vec<StaleStatistics> {
    let mut out: Vec<StaleStatistics> = Vec::new();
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
        match out.iter_mut().find(|x| x.schema == s.schema && x.table == s.table) {
            Some(x) => {
                x.names.push(s.name.clone());
                x.each.push((s.name.clone(), mods, s.last_updated.clone()));
            }
            None => out.push(StaleStatistics {
                schema: s.schema.clone(),
                table: s.table.clone(),
                rows,
                modifications: mods,
                last_updated: s.last_updated.clone(),
                names: vec![s.name.clone()],
                each: vec![(s.name.clone(), mods, s.last_updated.clone())],
            }),
        }
    }
    for x in &mut out {
        x.each.sort_by(|a, b| b.1.total_cmp(&a.1));
        if let Some((_, mods, at)) = x.each.first() {
            (x.modifications, x.last_updated) = (*mods, at.clone());
        }
    }
    out
}
