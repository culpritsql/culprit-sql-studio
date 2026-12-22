//! Portable indexes dashboard tile.

use std::collections::HashSet;

use culprit_model::{
    catalog_key, format,
    reports::{
        advice::{CandidateSource, IndexAdvice},
        dashboard::{ItemKind, MetricFormat, Tile, TileItem, TileKey, TileMetric, TileStatus},
    },
    t,
};

pub fn indexes(advice: &IndexAdvice, has_workload: bool) -> Tile {
    // A query that asks for two indexes still only takes its share of time once. A foreign key's index is for deletes on
    // the parent: the queries that merely name the key wouldn't necessarily get faster, so they don't count here.
    let mut seen = HashSet::new();
    let mut share = 0.0;
    let measured = advice.candidates.iter().filter(|c| c.source != CandidateSource::ForeignKey);
    for q in measured.flat_map(|c| &c.queries) {
        if seen.insert(q.id.as_str()) {
            share += q.share.unwrap_or(0.0);
        }
    }
    let share = share.min(1.0);
    let adds = advice.candidates.len();
    let cleanups = advice.cleanups.len();
    let reclaim: f64 = advice.cleanups.iter().filter_map(|c| c.size_bytes).sum();
    let size = (reclaim > 0.0).then(|| format::bytes(reclaim));
    let (a, c) = (adds.to_string(), cleanups.to_string());
    let takeaway = match (adds, cleanups) {
        (0, 0) if !has_workload => t!("view.dashboard.indexes.none_no_history"),
        (0, n) if !has_workload => match &size {
            Some(size) => t!("view.dashboard.indexes.cleanup_no_history_sized", n = n, count = &c, size = size),
            None => t!("view.dashboard.indexes.cleanup_no_history", n = n, count = &c),
        },
        (0, 0) => t!("view.dashboard.indexes.nothing"),
        (0, n) => match &size {
            Some(size) => t!("view.dashboard.indexes.cleanup_only_sized", n = n, count = &c, size = size),
            None => t!("view.dashboard.indexes.cleanup_only", n = n, count = &c),
        },
        (n, cleanups) => {
            let can_go = match &size {
                _ if cleanups == 0 => None,
                Some(size) => Some(t!("view.dashboard.indexes.can_go_sized", n = cleanups, count = &c, size = size)),
                None => Some(t!("view.dashboard.indexes.can_go", n = cleanups, count = &c)),
            };
            let queries = seen.len();
            match can_go {
                None if share >= 0.01 => {
                    t!("view.dashboard.indexes.add_share", n = n, count = &a, share = format::percent(share))
                }
                None if queries > 0 => t!(
                    "view.dashboard.indexes.add_queries",
                    n = n,
                    count = &a,
                    queries =
                        t!("view.dashboard.indexes.queries", n = queries, count = format::digits(queries.to_string()))
                ),
                None => t!("view.dashboard.indexes.add_worth", n = n, count = &a),
                Some(can_go) if share >= 0.01 => t!(
                    "view.dashboard.indexes.add_share_cleanup",
                    n = n,
                    count = &a,
                    share = format::percent(share),
                    cleanup = can_go
                ),
                Some(can_go) if queries > 0 => t!(
                    "view.dashboard.indexes.add_queries_cleanup",
                    n = n,
                    count = &a,
                    queries =
                        t!("view.dashboard.indexes.queries", n = queries, count = format::digits(queries.to_string())),
                    cleanup = can_go
                ),
                Some(can_go) => t!("view.dashboard.indexes.add_worth_cleanup", n = n, count = &a, cleanup = can_go),
            }
        }
    };
    let status = if adds > 0 && share >= 0.1 {
        TileStatus::Watch
    } else if adds + cleanups > 0 || !has_workload {
        TileStatus::Info
    } else {
        TileStatus::Good
    };
    let mut tile = Tile::new(TileKey::Indexes, status, takeaway);
    tile.detail = advice.notes.first().cloned().or_else(|| {
        (!advice.counters.is_empty()).then(|| t!("view.dashboard.indexes.counted", period = &advice.counters))
    });
    tile.metrics = vec![
        TileMetric::measured(
            "add",
            catalog_key!("view.dashboard.indexes.metric.add"),
            Some(adds as f64),
            MetricFormat::Integer,
        ),
        TileMetric::measured(
            "cleanup",
            catalog_key!("view.dashboard.indexes.metric.cleanup"),
            Some(cleanups as f64),
            MetricFormat::Integer,
        ),
        TileMetric::measured(
            "reclaim",
            catalog_key!("view.dashboard.indexes.metric.reclaim"),
            Some(reclaim),
            MetricFormat::Bytes,
        ),
        TileMetric::measured(
            "tables",
            catalog_key!("view.dashboard.indexes.metric.tables"),
            Some(advice.tables.len() as f64),
            MetricFormat::Integer,
        ),
    ];
    let mut items: Vec<TileItem> = advice
        .candidates
        .iter()
        .take(3)
        .map(|c| {
            let mut item = TileItem::new(
                ItemKind::IndexAdd,
                format!("{}.{}({})", c.schema, c.table, c.keys.join(", ")),
                format!("{} ({})", c.table, c.keys.join(", ")),
            );
            item.value = c.db_time_share.map(format::percent);
            item.share = c.db_time_share;
            item.query_id = c.queries.first().map(|q| q.id.clone());
            item.finding_id = c.finding_id.clone();
            item
        })
        .collect();
    items.extend(advice.cleanups.iter().take(2).map(|c| {
        let mut item = TileItem::new(
            ItemKind::IndexCleanup,
            format!("{}.{}.{}", c.schema, c.table, c.index),
            t!("view.dashboard.indexes.cleanup_item", index = &c.index, table = &c.table),
        );
        item.value = c.size_bytes.map(format::bytes);
        item.finding_id = c.finding_id.clone();
        item
    }));
    tile.items = items;
    tile
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::reports::advice::{AdviceQuery, IndexCandidate};

    fn candidate(source: CandidateSource, id: &str, share: f64) -> IndexCandidate {
        IndexCandidate {
            source,
            schema: "shop".into(),
            table: "orders".into(),
            keys: vec!["customer".into()],
            include: vec![],
            reason: String::new(),
            sql: None,
            filter: None,
            widens: None,
            queries: vec![AdviceQuery { id: id.into(), text: String::new(), share: Some(share), runs_per_day: None }],
            requests: vec![],
            db_time_share: Some(share),
            lookups: None,
            estimated_improvement: None,
            table_rows: None,
            writes_per_day: None,
            write_cost: None,
            verify: vec![],
            finding_id: Some(format!("missing:{id}")),
        }
    }

    #[test]
    fn only_distinct_queries_benefiting_from_access_paths_count_toward_attention() {
        let mut advice = IndexAdvice {
            candidates: vec![
                candidate(CandidateSource::PlanScan, "q1", 0.06),
                candidate(CandidateSource::Optimizer, "q1", 0.06),
                candidate(CandidateSource::ForeignKey, "q2", 0.2),
            ],
            ..Default::default()
        };
        let tile = indexes(&advice, true);
        assert_eq!(tile.status, TileStatus::Info);
        assert_eq!(tile.items[0].query_id.as_deref(), Some("q1"));
        assert_eq!(tile.items[0].finding_id.as_deref(), Some("missing:q1"));
        advice.candidates.push(candidate(CandidateSource::EngineBuilt, "q3", 0.06));
        let tile = indexes(&advice, true);
        assert_eq!(tile.status, TileStatus::Watch);
        assert_eq!(tile.items.len(), 3);
        assert_eq!(tile.metrics[0].value, Some(4.0));
    }
}
