//! Portable indexes dashboard tile.

use std::collections::HashSet;

use culprit_model::{catalog_key, format, t};

use super::{
    ItemKindOutput, MetricFormat, TileItemOutput, TileKeyOutput, TileMetricOutput, TileOutput, TileStatusOutput,
};

pub struct IndexTileQuery<'a> {
    pub id: &'a str,
    pub share: Option<f64>,
}

pub struct IndexTileCandidate<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub keys: &'a [String],
    pub is_foreign_key: bool,
    pub db_time_share: Option<f64>,
    pub queries: Vec<IndexTileQuery<'a>>,
    pub finding_id: Option<&'a str>,
}

pub struct IndexTileCleanup<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub index: &'a str,
    pub size_bytes: Option<f64>,
    pub finding_id: Option<&'a str>,
}

pub struct IndexesTileInput<'a> {
    pub has_workload: bool,
    pub candidates: &'a [IndexTileCandidate<'a>],
    pub cleanups: &'a [IndexTileCleanup<'a>],
    pub tables_count: usize,
    pub counters: &'a str,
    pub first_note: Option<&'a str>,
}

pub fn indexes(input: IndexesTileInput<'_>) -> TileOutput {
    // A query that asks for two indexes still only takes its share of time once. A foreign key's index is for deletes on
    // the parent: the queries that merely name the key wouldn't necessarily get faster, so they don't count here.
    let mut seen = HashSet::new();
    let mut share = 0.0;
    let measured = input.candidates.iter().filter(|c| !c.is_foreign_key);
    for q in measured.flat_map(|c| &c.queries) {
        if seen.insert(q.id) {
            share += q.share.unwrap_or(0.0);
        }
    }
    let share = share.min(1.0);
    let adds = input.candidates.len();
    let cleanups = input.cleanups.len();
    let reclaim: f64 = input.cleanups.iter().filter_map(|c| c.size_bytes).sum();
    let size = (reclaim > 0.0).then(|| format::bytes(reclaim));
    let history = input.has_workload;
    let (a, c) = (adds.to_string(), cleanups.to_string());
    let takeaway = match (adds, cleanups) {
        (0, 0) if !history => t!("view.dashboard.indexes.none_no_history"),
        (0, n) if !history => match &size {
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
                    queries = t!("view.dashboard.indexes.queries", n = queries, count = queries.to_string())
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
                    queries = t!("view.dashboard.indexes.queries", n = queries, count = queries.to_string()),
                    cleanup = can_go
                ),
                Some(can_go) => t!("view.dashboard.indexes.add_worth_cleanup", n = n, count = &a, cleanup = can_go),
            }
        }
    };
    let status = if adds > 0 && share >= 0.1 {
        TileStatusOutput::Watch
    } else if adds + cleanups > 0 || !history {
        TileStatusOutput::Info
    } else {
        TileStatusOutput::Good
    };
    let mut tile = TileOutput::new(TileKeyOutput::Indexes, status, takeaway);
    tile.detail = input.first_note.map(ToString::to_string).or_else(|| {
        (!input.counters.is_empty()).then(|| t!("view.dashboard.indexes.counted", period = input.counters))
    });
    tile.metrics = vec![
        TileMetricOutput::measured(
            "add",
            catalog_key!("view.dashboard.indexes.metric.add"),
            Some(adds as f64),
            MetricFormat::Integer,
        ),
        TileMetricOutput::measured(
            "cleanup",
            catalog_key!("view.dashboard.indexes.metric.cleanup"),
            Some(cleanups as f64),
            MetricFormat::Integer,
        ),
        TileMetricOutput::measured(
            "reclaim",
            catalog_key!("view.dashboard.indexes.metric.reclaim"),
            Some(reclaim),
            MetricFormat::Bytes,
        ),
        TileMetricOutput::measured(
            "tables",
            catalog_key!("view.dashboard.indexes.metric.tables"),
            Some(input.tables_count as f64),
            MetricFormat::Integer,
        ),
    ];
    let mut items: Vec<TileItemOutput> = input
        .candidates
        .iter()
        .take(3)
        .map(|c| {
            let mut item = TileItemOutput::new(
                ItemKindOutput::IndexAdd,
                format!("{}.{}({})", c.schema, c.table, c.keys.join(", ")),
                format!("{} ({})", c.table, c.keys.join(", ")),
            );
            item.value = c.db_time_share.map(format::percent);
            item.share = c.db_time_share;
            item.query_id = c.queries.first().map(|q| q.id.to_string());
            item.finding_id = c.finding_id.map(ToString::to_string);
            item
        })
        .collect();
    items.extend(input.cleanups.iter().take(2).map(|c| {
        let mut item = TileItemOutput::new(
            ItemKindOutput::IndexCleanup,
            format!("{}.{}.{}", c.schema, c.table, c.index),
            t!("view.dashboard.indexes.cleanup_item", index = c.index, table = c.table),
        );
        item.value = c.size_bytes.map(format::bytes);
        item.finding_id = c.finding_id.map(ToString::to_string);
        item
    }));
    tile.items = items;
    tile
}
