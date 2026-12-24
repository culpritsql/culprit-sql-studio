//! Portable indexes dashboard tile.

use culprit_model::{
    catalog_key, format,
    reports::{
        advice::{AdviceList, IndexAdvice},
        dashboard::{ItemKind, MetricFormat, Tile, TileItem, TileKey, TileMetric, TileStatus},
    },
    t,
};

pub fn indexes(advice: &IndexAdvice, has_workload: bool) -> Tile {
    let note = advice.notes.first().map(|note| note.message().render());
    if advice.definitions_unread() {
        return Tile::new(TileKey::Indexes, TileStatus::Unavailable, note.unwrap_or_default());
    }
    let totals = advice.totals();
    let share = totals.needed_share.unwrap_or(0.0);
    let adds = advice.candidates.len();
    let cleanups = advice.cleanups.len();
    // The tile names a size only when every index to clean up has one.
    let reclaim = if advice.cleanups.is_empty() { Some(0.0) } else { totals.freed_bytes };
    let reclaim = reclaim.filter(|_| !totals.freed_at_least);
    let size = reclaim.filter(|size| *size > 0.0).map(format::bytes);
    let (a, c) = (format::digits(adds.to_string()), format::digits(cleanups.to_string()));
    let takeaway = match (adds, cleanups) {
        (0, 0) if !has_workload && advice.unjudged(AdviceList::Cleanups).is_none() => {
            t!("view.dashboard.indexes.none_no_history")
        }
        (0, 0) if !advice.unjudged.is_empty() => t!("view.dashboard.indexes.none_unjudged"),
        (0, 0) => t!("view.dashboard.indexes.nothing"),
        (0, n) if !has_workload => match &size {
            Some(size) => t!("view.dashboard.indexes.cleanup_no_history_sized", n = n, count = &c, size = size),
            None => t!("view.dashboard.indexes.cleanup_no_history", n = n, count = &c),
        },
        (0, n) if advice.unjudged(AdviceList::Candidates).is_some() => {
            t!("view.dashboard.indexes.cleanup_unjudged", n = n, count = &c)
        }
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
            let queries = advice.queries_that_need_indexes().count();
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
    } else if adds + cleanups > 0 || !has_workload || !advice.unjudged.is_empty() {
        TileStatus::Info
    } else {
        TileStatus::Good
    };
    let mut tile = Tile::new(TileKey::Indexes, status, takeaway);
    let nothing_seen = advice.unjudged.first().filter(|_| adds + cleanups == 0);
    tile.detail = nothing_seen.map(|unjudged| unjudged.why.message().render()).or(note).or_else(|| {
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
            reclaim,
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
            )
            .named("index");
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
    use culprit_model::reports::advice::{
        AdviceGap, AdviceQuery, CandidateSource, CleanupKind, IndexCandidate, IndexCleanup, UnjudgedAdvice,
    };

    fn candidate(source: CandidateSource, id: &str, share: f64) -> IndexCandidate {
        IndexCandidate {
            source,
            schema: "shop".into(),
            table: "orders".into(),
            keys: vec!["customer".into()],
            include: vec![],
            reason: Default::default(),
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

    fn cleanup(size_bytes: Option<f64>) -> IndexCleanup {
        IndexCleanup {
            kind: CleanupKind::Unused,
            schema: "shop".into(),
            table: "orders".into(),
            index: "orders_note".into(),
            keys: vec!["note".into()],
            other: None,
            other_keys: Vec::new(),
            size_bytes,
            reads: Some(0.0),
            writes: None,
            reason: Default::default(),
            sql: None,
            caveats: Vec::new(),
            finding_id: None,
        }
    }

    /// Every reader takes these totals. The app used to add the rows up again and counted a query once per index.
    #[test]
    fn totals_count_a_query_once_and_say_when_a_size_is_missing() {
        let candidates = vec![
            candidate(CandidateSource::PlanScan, "q1", 0.25),
            candidate(CandidateSource::Optimizer, "q1", 0.25),
            candidate(CandidateSource::Optimizer, "q2", 0.125),
            candidate(CandidateSource::ForeignKey, "q3", 0.5),
        ];
        let read = |sizes: &[Option<f64>]| {
            let cleanups = sizes.iter().map(|size| cleanup(*size)).collect();
            let advice = IndexAdvice { candidates: candidates.clone(), cleanups, ..Default::default() };
            let totals = advice.totals();
            assert_eq!(totals.needed_share, Some(0.375));
            let reclaim = indexes(&advice, true).metrics.iter().find(|metric| metric.key == "reclaim").unwrap().value;
            (totals.freed_bytes, totals.freed_at_least, reclaim)
        };
        assert_eq!(read(&[Some(10.0), Some(5.0)]), (Some(15.0), false, Some(15.0)));
        assert_eq!(read(&[Some(10.0), None]), (Some(10.0), true, None));
        assert_eq!(read(&[None]), (None, true, None));
        assert_eq!(read(&[]), (None, false, Some(0.0)));
        assert_eq!(IndexAdvice::default().totals().needed_share, None);
    }

    /// The headline counts what to add and what to drop, and measures either only where it was measured.
    #[test]
    fn a_headline_says_what_is_known_about_the_gain() {
        let said = |share: Option<f64>, size: Option<f64>| {
            let candidates = share.map(|share| candidate(CandidateSource::PlanScan, "q1", share)).into_iter().collect();
            let cleanups = size.map(|size| cleanup((size > 0.0).then_some(size))).into_iter().collect();
            indexes(&IndexAdvice { candidates, cleanups, ..Default::default() }, true).takeaway
        };
        let add = |share| t!("view.dashboard.indexes.add_share", n = 1, count = "1", share = format::percent(share));
        let queries = t!("view.dashboard.indexes.queries", n = 1, count = "1");
        assert_eq!(said(Some(0.01), None), add(0.01));
        let counted = t!("view.dashboard.indexes.add_queries", n = 1, count = "1", queries = &queries);
        assert_eq!(said(Some(0.009), None), counted);

        let megabyte = 1024.0 * 1024.0;
        let sized = t!("view.dashboard.indexes.can_go_sized", n = 1, count = "1", size = format::bytes(megabyte));
        let unsized_ = t!("view.dashboard.indexes.can_go", n = 1, count = "1");
        let both = |share, cleanup: &str| {
            let share = format::percent(share);
            t!("view.dashboard.indexes.add_share_cleanup", n = 1, count = "1", share = share, cleanup = cleanup)
        };
        assert_eq!(said(Some(0.01), Some(megabyte)), both(0.01, &sized));
        assert_eq!(said(Some(0.01), Some(0.0)), both(0.01, &unsized_));
        let few =
            t!("view.dashboard.indexes.add_queries_cleanup", n = 1, count = "1", queries = queries, cleanup = unsized_);
        assert_eq!(said(Some(0.009), Some(0.0)), few);
        let mut unasked = candidate(CandidateSource::ForeignKey, "q1", 0.5);
        unasked.queries.clear();
        let alone = |cleanups| {
            indexes(&IndexAdvice { candidates: vec![unasked.clone()], cleanups, ..Default::default() }, true).takeaway
        };
        assert_eq!(alone(vec![]), t!("view.dashboard.indexes.add_worth", n = 1, count = "1"));
        assert_ne!(alone(vec![cleanup(None)]), few);
    }

    #[test]
    fn definitions_that_nobody_could_read_are_no_all_clear() {
        let unread = unjudged(AdviceList::Candidates, AdviceGap::Definitions);
        let notes = vec!["Nobody could look.".into()];
        let tile = indexes(&IndexAdvice { unjudged: vec![unread], notes, ..Default::default() }, true);
        assert_eq!((tile.status, tile.takeaway.as_str()), (TileStatus::Unavailable, "Nobody could look."));
    }

    fn unjudged(list: AdviceList, gap: AdviceGap) -> UnjudgedAdvice {
        UnjudgedAdvice { list, gap, why: "Too little to go on.".into() }
    }

    #[test]
    fn a_list_that_nobody_could_judge_is_no_all_clear() {
        let tile = |list, gap, cleanups| {
            let advice = IndexAdvice { unjudged: vec![unjudged(list, gap)], cleanups, ..Default::default() };
            indexes(&advice, gap != AdviceGap::NoQueryHistory)
        };
        let nothing = tile(AdviceList::Cleanups, AdviceGap::YoungUsageCounters, vec![]);
        assert_eq!(nothing.status, TileStatus::Info);
        assert_eq!(nothing.takeaway, t!("view.dashboard.indexes.none_unjudged"));
        assert_eq!(nothing.detail.as_deref(), Some("Too little to go on."));
        let no_history = tile(AdviceList::Candidates, AdviceGap::NoQueryHistory, vec![]);
        assert_eq!(no_history.takeaway, t!("view.dashboard.indexes.none_no_history"));
        let gaps =
            [(AdviceList::Candidates, AdviceGap::NoQueryHistory), (AdviceList::Cleanups, AdviceGap::OtherServers)];
        let advice = IndexAdvice { unjudged: gaps.map(|(list, gap)| unjudged(list, gap)).into(), ..Default::default() };
        let neither = indexes(&advice, false).takeaway;
        assert_eq!(neither, t!("view.dashboard.indexes.none_unjudged"), "nobody judged what can be cleaned up");
        let one = tile(AdviceList::Candidates, AdviceGap::NoPlans, vec![cleanup(None)]);
        assert_eq!(one.takeaway, t!("view.dashboard.indexes.cleanup_unjudged", n = 1, count = "1"));
    }

    #[test]
    fn an_index_that_only_helps_deletes_needs_no_look() {
        let status = |share, cleanups: Vec<IndexCleanup>, has_workload| {
            let candidates = Option::<f64>::map(share, |share| candidate(CandidateSource::PlanScan, "q1", share));
            let advice = IndexAdvice { candidates: candidates.into_iter().collect(), cleanups, ..Default::default() };
            indexes(&advice, has_workload).status
        };
        assert_eq!(
            [status(Some(0.1), vec![], true), status(Some(0.099), vec![], true)],
            [TileStatus::Watch, TileStatus::Info]
        );
        assert_eq!([status(None, vec![], true), status(None, vec![], false)], [TileStatus::Good, TileStatus::Info]);
        assert_eq!(status(None, vec![cleanup(None)], true), TileStatus::Info);
    }
}
