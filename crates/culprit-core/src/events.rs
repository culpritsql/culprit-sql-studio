//! Correlate the admitted timeline with this scan's query changes.
use crate::changes::Changes;
use culprit_model::{changes::epoch, events::in_range};

pub type ChangeEvent = culprit_model::events::ChangeEvent<crate::JobExecutionIdentity>;

/// Correlate with the admitted grammar of this comparison's measured source.
pub fn correlate_in(
    changes: &mut Changes,
    events: Vec<ChangeEvent>,
    engine: culprit_model::ResolvedEngine,
) -> culprit_model::error::Result<()> {
    culprit_model::engine_access::EngineAccess::admitted(engine).require_owner(&changes.engine)?;
    correlate_for_grammar(changes, events, engine.grammar());
    Ok(())
}

fn correlate_for_grammar(
    changes: &mut Changes,
    events: Vec<ChangeEvent>,
    grammar: &culprit_model::dialect::grammar::GrammarProfile,
) {
    let (Some(b0), Some(_r0), Some(r1)) =
        (epoch(&changes.baseline.start), epoch(&changes.recent.start), epoch(&changes.recent.end))
    else {
        return;
    };
    let events = in_range(events, b0, r1);
    changes.events = culprit_model::events::correlate_events_for_grammar(
        &changes.recent.start,
        &changes.recent.end,
        &mut changes.queries,
        &mut changes.summary,
        events,
        grammar,
    );
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use culprit_model::events::{around_then, link};

    use super::{ChangeEvent, Changes, correlate_for_grammar, correlate_in};
    use culprit_model::changes::{
        ChangeStatus, CompareOptions, Period, PeriodData, PeriodStats, PlanPeriods, QueryChange, QueryPeriods,
    };
    use culprit_model::events::{EventAction, EventKind, EventSource, EventTable};
    use culprit_model::workload::TimelineSource;

    fn stats(runs: f64, mean: f64) -> PeriodStats {
        PeriodStats::measured(runs, runs * mean)
    }

    fn changes(queries: Vec<QueryPeriods>) -> Changes {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let mut recent_total = PeriodStats::measured(0.0, 0.0);
        let mut baseline_total = PeriodStats::measured(0.0, 0.0);
        for q in &queries {
            q.baseline.iter().for_each(|s| baseline_total.add(s));
            q.recent.iter().for_each(|s| recent_total.add(s));
        }
        let data = PeriodData {
            population: None,
            source: TimelineSource::Scans,
            baseline: Period { start: "2026-10-11T08:00:00Z".into(), end: "2026-10-11T12:00:00Z".into() },
            recent: Period { start: "2026-10-11T12:00:00Z".into(), end: "2026-10-11T16:00:00Z".into() },
            baseline_total,
            recent_total,
            baseline_coverage: 1.0,
            queries,
            notes: vec![],
            unavailable: None,
            periods_from_scans: None,
        };
        crate::changes::compare_in(
            "shop",
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES),
            data,
            &CompareOptions::default(),
        )
    }

    fn query(id: &str, text: &str, b: Option<PeriodStats>, r: Option<PeriodStats>) -> QueryPeriods {
        QueryPeriods { query_id: id.into(), text: text.into(), baseline: b, recent: r, ..Default::default() }
    }

    fn dropped(table: EventTable, at: &str) -> ChangeEvent {
        ChangeEvent::new(
            EventKind::Index,
            EventSource::Scans,
            &table.object_subject("ix"),
            at,
            format!("Index ix was dropped from {table}"),
        )
        .action(EventAction::Dropped)
        .table(table)
        .between("2026-10-11T11:00:00Z")
    }

    #[test]
    fn scoped_event_correlation_matches_saved_for_each_engine() {
        let mut expected = [
            r#"Changes { connection: "shop", engine: EngineId("mssql"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM shop.orders", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some(EventTable { schema: "shop", name: "orders" }), object: None, minor: false, by: None, mark_id: None, job_execution: None }] }"#,
            r#"Changes { connection: "shop", engine: EngineId("postgres"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM shop.orders", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some(EventTable { schema: "shop", name: "orders" }), object: None, minor: false, by: None, mark_id: None, job_execution: None }] }"#,
            r#"Changes { connection: "shop", engine: EngineId("yugabyte"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM shop.orders", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some(EventTable { schema: "shop", name: "orders" }), object: None, minor: false, by: None, mark_id: None, job_execution: None }] }"#,
            r#"Changes { connection: "shop", engine: EngineId("mysql"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM shop.orders", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some(EventTable { schema: "shop", name: "orders" }), object: None, minor: false, by: None, mark_id: None, job_execution: None }] }"#,
            r#"Changes { connection: "shop", engine: EngineId("sqlite"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM shop.orders", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some(EventTable { schema: "shop", name: "orders" }), object: None, minor: false, by: None, mark_id: None, job_execution: None }] }"#,
            r#"Changes { connection: "shop", engine: EngineId("clickhouse"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM shop.orders", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some(EventTable { schema: "shop", name: "orders" }), object: None, minor: false, by: None, mark_id: None, job_execution: None }] }"#,
        ].into_iter();
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            let mut scoped = changes(vec![query(
                "orders",
                "SELECT id FROM shop.orders",
                Some(stats(100.0, 2.0)),
                Some(stats(100.0, 80.0)),
            )]);
            scoped.engine = owner.id();
            let event = dropped(EventTable::new("shop", "orders"), "2026-10-11T12:15:00Z");
            correlate_in(&mut scoped, vec![event], owner).unwrap();
            assert!(!scoped.queries[0].context.is_empty());
            assert_eq!(format!("{:?}", scoped), expected.next().unwrap(), "{:?}", owner.id());
        }
        assert!(expected.next().is_none());
    }

    #[test]
    fn scoped_event_correlation_uses_quoted_relations_and_checks_owner_first() {
        let mut expected = [
            r#"Changes { connection: "shop", engine: EngineId("mysql"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM `shop`.`orders`", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some(EventTable { schema: "shop", name: "orders" }), object: None, minor: false, by: None, mark_id: None, job_execution: None }] }"#,
            r#"Changes { connection: "shop", engine: EngineId("mssql"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM [shop].[orders]", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some(EventTable { schema: "shop", name: "orders" }), object: None, minor: false, by: None, mark_id: None, job_execution: None }] }"#,
        ].into_iter();
        let roster = culprit_portable_roster::builtin_roster();
        let foreign = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        for (engine, text) in [
            (culprit_portable_roster::engine_ids::MYSQL, "SELECT id FROM `shop`.`orders`"),
            (culprit_portable_roster::engine_ids::MSSQL, "SELECT id FROM [shop].[orders]"),
        ] {
            let owner = roster.require(&engine).unwrap();
            let mut initial = changes(vec![query("orders", text, Some(stats(100.0, 2.0)), Some(stats(100.0, 80.0)))]);
            initial.engine = engine.clone();
            let events = vec![dropped(EventTable::new("shop", "orders"), "2026-10-11T12:15:00Z")];

            let mut control = initial.clone();
            correlate_for_grammar(&mut control, events.clone(), foreign.grammar());
            assert!(control.queries[0].context.is_empty());
            let mut scoped = initial.clone();
            correlate_in(&mut scoped, events.clone(), owner).unwrap();
            assert_eq!(scoped.queries[0].context.len(), 1);
            assert_eq!(format!("{:?}", scoped), expected.next().unwrap());

            let expected =
                culprit_model::engine_access::EngineAccess::admitted(foreign).require_owner(engine).unwrap_err();
            let before = serde_json::to_vec(&initial).unwrap();
            let error = correlate_in(&mut initial, events.clone(), foreign).unwrap_err();
            assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap());
            assert_eq!(serde_json::to_vec(&initial).unwrap(), before);

            initial.baseline.start.clear();
            let before = serde_json::to_vec(&initial).unwrap();
            correlate_in(&mut initial, events.clone(), owner).unwrap();
            let error = correlate_in(&mut initial, events, foreign).unwrap_err();
            assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap());
            assert_eq!(serde_json::to_vec(&initial).unwrap(), before);
        }
        assert!(expected.next().is_none());
    }

    #[test]
    fn replay_uses_identifier_components_for_query_changes_even_when_dotted_labels_collide() {
        let roster = culprit_portable_roster::builtin_roster();
        let at = "2026-10-11T12:15:00Z";
        let events = [dropped(EventTable::new("a.b", "c"), at), dropped(EventTable::new("a", "b.c"), at)];
        assert_ne!(events[0].id, events[1].id);
        let wire = serde_json::to_vec(&events).unwrap();
        let reopened: Vec<ChangeEvent> = serde_json::from_slice(&wire).unwrap();
        assert_eq!(events.as_slice(), reopened);
        let mut report = changes(vec![
            query("schema", r#"SELECT id FROM "a.b"."c""#, Some(stats(100.0, 2.0)), Some(stats(100.0, 80.0))),
            query("table", r#"SELECT id FROM "a"."b.c""#, Some(stats(100.0, 2.0)), Some(stats(100.0, 80.0))),
            query("other", r#"SELECT id FROM "a"."c""#, Some(stats(100.0, 2.0)), Some(stats(100.0, 80.0))),
        ]);
        let owner = roster.require(&report.engine).unwrap();
        correlate_in(&mut report, reopened, owner).unwrap();
        let links = |id| &report.queries.iter().find(|row| row.query_id == id).unwrap().context;
        for (id, event) in ["schema", "table"].into_iter().zip(&events) {
            assert_eq!(links(id).len(), 1);
            assert_eq!(links(id)[0].event, event.id);
        }
        assert!(links("other").is_empty());
    }

    #[test]
    fn an_index_dropped_from_the_table_a_query_reads_explains_it() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut c = changes(vec![
            query(
                "orders",
                "SELECT * FROM public.orders o WHERE o.status = $1",
                Some(stats(100.0, 2.0)),
                Some(stats(100.0, 9.0)),
            ),
            query("users", "SELECT * FROM users WHERE id = $1", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0))),
        ]);
        let events = vec![
            dropped(EventTable::new("public", "orders"), "2026-10-11T12:00:00Z"),
            ChangeEvent::new(
                EventKind::Statistics,
                EventSource::Database,
                "public.users",
                "2026-10-11T11:30:00Z",
                "Statistics on public.users were updated",
            )
            .table(EventTable::new("public", "users"))
            .minor(),
            ChangeEvent::new(EventKind::Mark, EventSource::Mark, "deploy", "2026-10-11T02:00:00Z", "deploy v1.4.1"),
        ];
        {
            let owner = crate::test_support::engine(&roster, &c.engine);
            crate::events::correlate_in(&mut c, events, owner).unwrap()
        };
        let orders = c.queries.iter().find(|q| q.query_id == "orders").unwrap();
        assert_eq!(orders.context.len(), 1);
        assert!(orders.context[0].strong);
        assert!(orders.headline.contains("Around then: Index ix was dropped from public.orders between the Sun 11:00 UTC and 12:00 UTC scans (this query uses public.orders)."), "{}", orders.headline);
        let users = c.queries.iter().find(|q| q.query_id == "users").unwrap();
        assert!(users.context.is_empty(), "statistics without a plan change don't explain it");
        // The mark is outside both periods; the unused statistics update is routine, so neither is listed.
        assert_eq!(c.events.len(), 1, "{:?}", c.events);
        assert!(c.summary.ends_with("Around then: an index change."), "{}", c.summary);
    }

    #[test]
    fn throttling_explains_slower_runs_with_the_same_plan_only() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut same = query("same", "SELECT 1 FROM t", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0)));
        same.plans = vec![PlanPeriods {
            id: "a".into(),
            baseline: Some(stats(100.0, 2.0)),
            recent: Some(stats(100.0, 9.0)),
            ..Default::default()
        }];
        let mut switched = query("switched", "SELECT 2 FROM t", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0)));
        switched.plans = vec![
            PlanPeriods { id: "a".into(), baseline: Some(stats(100.0, 2.0)), ..Default::default() },
            PlanPeriods {
                id: "b".into(),
                recent: Some(stats(100.0, 9.0)),
                first_recent: Some("2026-10-11T12:30:00Z".into()),
                ..Default::default()
            },
        ];
        let mut c = changes(vec![same, switched]);
        let throttle = ChangeEvent::new(
            EventKind::Throttle,
            EventSource::Cloud,
            "cpu-credits",
            "2026-10-11T13:00:00Z",
            "CPU credits ran out",
        )
        .until("2026-10-11T14:10:00Z");
        {
            let owner = crate::test_support::engine(&roster, &c.engine);
            crate::events::correlate_in(&mut c, vec![throttle], owner).unwrap()
        };
        let same = c.queries.iter().find(|q| q.query_id == "same").unwrap();
        assert_eq!(same.context.len(), 1);
        assert!(same.headline.contains("CPU credits ran out from Sun 13:00 UTC to 14:10 UTC"), "{}", same.headline);
        let switched = c.queries.iter().find(|q| q.query_id == "switched").unwrap();
        assert!(switched.context.is_empty(), "a plan change is the better explanation");
    }

    // When an event happened, why it may explain a query and what changed around then, word for word: the messages
    // come from locales/en.json.
    #[test]
    fn events_say_what_changed_in_english() {
        let roster = culprit_portable_roster::builtin_roster();
        let at = "2026-10-11T12:00:00Z";
        let kinds = [
            EventKind::Mark,
            EventKind::Index,
            EventKind::Table,
            EventKind::Code,
            EventKind::Setting,
            EventKind::Version,
            EventKind::Restart,
            EventKind::StatsReset,
            EventKind::Statistics,
            EventKind::Throttle,
        ];
        let mark = ChangeEvent::new(EventKind::Mark, EventSource::Mark, "m", at, "deploy");
        let mut out = vec![
            mark.when(),
            mark.clone().between("2026-10-11T11:00:00Z").when(),
            mark.clone().until("2026-10-11T14:10:00Z").when(),
        ];
        let mut whys = BTreeSet::new();
        let tables = vec![EventTable::new("public", "orders")];
        for kind in kinds {
            for status in [ChangeStatus::Regressed, ChangeStatus::Improved, ChangeStatus::New, ChangeStatus::Stopped] {
                for action in [None, Some(EventAction::Created), Some(EventAction::Dropped), Some(EventAction::Changed)]
                {
                    for (table, object) in [(Some(&tables[0]), None), (None, Some("dbo.p")), (None, Some("orders"))] {
                        for switched in [false, true] {
                            let mut e = ChangeEvent::new(kind, EventSource::Database, "s", at, "t");
                            e.action = action;
                            e.table = table.cloned();
                            e.object = object.map(str::to_string);
                            let q = QueryChange {
                                query_id: "q".into(),
                                text: "SELECT * FROM public.orders".into(),
                                object_name: Some("dbo.p".into()),
                                status,
                                baseline: None,
                                recent: None,
                                ratio: None,
                                impact_ms: 0.0,
                                recent_share: 0.0,
                                plan_switch: switched.then(|| culprit_model::changes::PlanSwitch {
                                    from: "a".into(),
                                    to: "b".into(),
                                    from_label: None,
                                    to_label: None,
                                    at: None,
                                    what: None,
                                }),
                                same_plan: false,
                                headline: String::new(),
                                reason: None,
                                context: vec![],
                            };
                            if let Some((_, l)) = link(&e, &q, &tables, None, (0.0, f64::MAX)) {
                                whys.insert(format!("{} ({})", l.why, l.strong));
                            }
                        }
                    }
                }
            }
        }
        out.extend(whys);
        let event = |kind: EventKind, title: &str| ChangeEvent::new(kind, EventSource::Database, title, at, title);
        for kind in kinds {
            out.push(around_then(&[event(kind, "deploy v1.4.2")]).unwrap_or_default());
            out.push(around_then(&[event(kind, "a"), event(kind, "b")]).unwrap_or_default());
        }
        let long = "a mark whose title goes on and on well past the sixty characters a summary quotes";
        out.push(around_then(&[event(EventKind::Mark, long)]).unwrap_or_default());
        out.push(around_then(&kinds.map(|k| event(k, "x"))).unwrap_or_default());
        out.push(around_then(&[event(EventKind::Index, "x"), event(EventKind::Restart, "y")]).unwrap_or_default());
        let mut c = changes(vec![query(
            "orders",
            "SELECT * FROM public.orders o WHERE o.status = $1",
            Some(stats(100.0, 2.0)),
            Some(stats(100.0, 9.0)),
        )]);
        {
            let owner = crate::test_support::engine(&roster, &c.engine);
            crate::events::correlate_in(
                &mut c,
                vec![dropped(EventTable::new("public", "orders"), "2026-10-11T12:00:00Z")],
                owner,
            )
            .unwrap()
        };
        out.push(c.queries[0].headline.clone());
        out.push(c.summary.clone());
        let got = out.join("\n");
        assert_eq!(
            got,
            r#"at Sun 12:00 UTC
between the Sun 11:00 UTC and 12:00 UTC scans
from Sun 12:00 UTC to 14:10 UTC
a new version can plan queries differently (true)
a trigger on public.orders runs with this query (true)
after a restart caches are cold and plans compile again (false)
it's this query's procedure or function (true)
marked on the timeline (true)
queries that start or stop usually ship with a deploy (true)
settings apply to every query (false)
statistics on public.orders feed this query's plan, which changed (true)
the cloud held the server back while this query ran slower (true)
this query reads orders (true)
this query uses public.orders (false)
this query uses public.orders (true)
a mark ("deploy v1.4.2")
2 marks
an index change
2 index changes
a table change
2 table changes
a procedure or view change
2 procedure or view changes
a setting change
2 setting changes
an upgrade
2 upgrades
a restart
2 restarts
a statistics reset
2 statistics resets
a statistics update
2 statistics updates
cloud throttling
2 throttling episodes
a mark ("a mark whose title goes on and on well past the sixty chara…")
a mark ("x"), an index change, a table change, a procedure or view change, a setting change, an upgrade, a restart, a statistics reset, a statistics update and cloud throttling
an index change and a restart
Got 4.5× slower (2.0 ms → 9.0 ms per run). Around then: Index ix was dropped from public.orders between the Sun 11:00 UTC and 12:00 UTC scans (this query uses public.orders).
Database time per hour rose 4.5×: 50 ms → 225 ms. 1 query got slower. Around then: an index change."#
        );
    }

    #[test]
    fn events_after_the_change_dont_explain_it() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut q = query("q", "SELECT * FROM orders", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0)));
        q.plans = vec![
            PlanPeriods { id: "a".into(), baseline: Some(stats(100.0, 2.0)), ..Default::default() },
            PlanPeriods {
                id: "b".into(),
                recent: Some(stats(100.0, 9.0)),
                first_recent: Some("2026-10-11T12:30:00Z".into()),
                ..Default::default()
            },
        ];
        let mut c = changes(vec![q]);
        {
            let owner = crate::test_support::engine(&roster, &c.engine);
            crate::events::correlate_in(
                &mut c,
                vec![ChangeEvent::new(EventKind::Mark, EventSource::Mark, "late", "2026-10-11T15:00:00Z", "rollback")],
                owner,
            )
            .unwrap()
        };
        assert!(c.queries[0].context.is_empty(), "the plan changed at 12:30, before the mark");
        assert_eq!(c.events.len(), 1, "it is still listed for the period");
    }

    #[test]
    fn imported_native_events_are_visible_but_cannot_establish_query_cause_by_overlap_or_object_name() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut changes =
            changes(vec![query("q", "SELECT * FROM orders", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0)))]);
        let mut imported = ChangeEvent::new(
            EventKind::NativeEvent,
            EventSource::ImportedArtifact,
            "artifact:0",
            "2026-10-11T11:55:00Z",
            culprit_model::message!("native_logs.mssql.attention.title"),
        );
        imported.table = Some(EventTable::new("public", "orders"));
        assert!(
            link(&imported, &changes.queries[0], &[EventTable::new("", "orders")], None, (0.0, f64::MAX)).is_none()
        );
        let mut forged_kind = imported.clone();
        forged_kind.kind = EventKind::Table;
        assert!(
            link(&forged_kind, &changes.queries[0], &[EventTable::new("", "orders")], None, (0.0, f64::MAX)).is_none()
        );
        {
            let owner = crate::test_support::engine(&roster, &changes.engine);
            crate::events::correlate_in(&mut changes, vec![imported.clone()], owner).unwrap()
        };
        assert!(changes.queries[0].context.is_empty());
        assert_eq!(changes.events, [imported]);
    }

    #[test]
    fn new_queries_line_up_with_deploys_and_procedures_with_their_queries() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut proc = query("proc", "EXEC dbo.GetOrders @id", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0)));
        proc.object_name = Some("dbo.GetOrders".into());
        let mut c = changes(vec![query("new", "SELECT * FROM invoices", None, Some(stats(400.0, 3.0))), proc]);
        let events = vec![
            ChangeEvent::new(EventKind::Mark, EventSource::Mark, "deploy", "2026-10-11T11:50:00Z", "deploy v1.4.2"),
            ChangeEvent::new(
                EventKind::Code,
                EventSource::Database,
                "dbo.getorders",
                "2026-10-11T11:55:00Z",
                "Procedure dbo.GetOrders was altered",
            )
            .object("dbo.GetOrders")
            .action(EventAction::Changed),
        ];
        {
            let owner = crate::test_support::engine(&roster, &c.engine);
            crate::events::correlate_in(&mut c, events, owner).unwrap()
        };
        let new = c.queries.iter().find(|q| q.query_id == "new").unwrap();
        assert_eq!(new.context[0].event, "mark:deploy:2026-10-11T11:50:00Z");
        let proc = c.queries.iter().find(|q| q.query_id == "proc").unwrap();
        assert!(proc.context[0].why.contains("procedure"), "{:?}", proc.context);
        assert!(c.summary.contains("a mark (\"deploy v1.4.2\") and a procedure or view change"), "{}", c.summary);
    }
}

#[cfg(test)]
mod saved_text;

#[cfg(test)]
mod job_execution_tests;
