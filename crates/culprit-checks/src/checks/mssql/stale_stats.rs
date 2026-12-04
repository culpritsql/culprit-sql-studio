use crate::checks::maintenance::{Stale, stale_stats};
use culprit_core::SnapshotDraft as Snapshot;
use culprit_model::EngineId;

/// Whether the database says AUTO_UPDATE_STATISTICS is off (unknown counts as on, SQL Server's default).
pub(crate) fn auto_update_enabled(snapshot: &Snapshot, engine: EngineId) -> bool {
    engine == culprit_core::engine_ids::MSSQL
        && !snapshot
            .setting("is_auto_update_stats_on")
            .is_some_and(|s| matches!(s.value.trim(), "0" | "false" | "False"))
}

/// The changes after which SQL Server itself considers a statistic out of date: 500 + 20% of the rows, or on
/// compatibility level 130 and later the smaller √(1000 × rows). A statistic below it is as fresh as SQL Server keeps it.
pub(crate) fn update_threshold(snapshot: &Snapshot, rows: f64) -> f64 {
    let classic = 500.0 + 0.2 * rows;
    let level = snapshot.setting("compatibility_level").and_then(|s| s.value.trim().parse::<u32>().ok());
    if level.is_none_or(|l| l >= 130) { classic.min((1000.0 * rows).sqrt()) } else { classic }
}

/// SQL Server statistics past SQL Server's own update threshold, and changed by a fifth of the table.
pub(crate) fn stale_tables(snapshot: &Snapshot, engine: EngineId) -> Vec<Stale> {
    if engine != culprit_core::engine_ids::MSSQL {
        return Vec::new();
    }
    let mut out: Vec<Stale> = Vec::new();
    for s in &snapshot.statistics {
        let (Some(stat_rows), Some(mods)) = (s.rows, s.modifications) else {
            continue;
        };
        let table_rows = snapshot.table(&s.schema, &s.table).and_then(|t| t.rows).unwrap_or(0.0);
        let rows = stat_rows.max(table_rows);
        let threshold = (rows * 0.2).max(1000.0).max(update_threshold(snapshot, rows));
        if rows < 10_000.0 || mods < threshold {
            continue;
        }
        match out.iter_mut().find(|x| x.schema == s.schema && x.table == s.table) {
            Some(x) => {
                x.names.push(s.name.clone());
                x.each.push((s.name.clone(), mods, s.last_updated.clone()));
            }
            None => out.push(stale_stats::new_stale(
                s.schema.clone(),
                s.table.clone(),
                rows,
                mods,
                s.last_updated.clone(),
                vec![s.name.clone()],
                vec![(s.name.clone(), mods, s.last_updated.clone())],
            )),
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
