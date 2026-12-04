use crate::checks::maintenance::{DEAD_MARGIN, Stale, autovacuum_trigger, stale_stats};
use culprit_core::SnapshotDraft as Snapshot;
use culprit_model::EngineId;

pub(crate) fn stale_tables(snapshot: &Snapshot, engine: EngineId) -> Vec<Stale> {
    if engine != culprit_core::engine_ids::POSTGRES {
        return Vec::new();
    }
    snapshot
        .tables
        .iter()
        .filter_map(|t| {
            let rows = t.rows?;
            let mods = t.modifications_since_analyze?;
            let trigger = autovacuum_trigger(snapshot, t, rows, "analyze").map_or(0.0, |tr| tr * DEAD_MARGIN);
            if rows < 10_000.0 || mods < (rows * 0.2).max(10_000.0).max(trigger) {
                return None;
            }
            Some(stale_stats::new_stale(
                t.schema.clone(),
                t.name.clone(),
                rows,
                mods,
                t.last_analyze.clone(),
                Vec::new(),
                Vec::new(),
            ))
        })
        .collect()
}
