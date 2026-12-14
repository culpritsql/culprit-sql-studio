//! "What changed" between two periods: which periods, and where the numbers come from. Query Store answers from its
//! own intervals; sources that only keep running totals (pg_stat_statements, performance_schema) answer from the
//! differences between Culprit's earlier scans, snapped to the scans it has.

use culprit_core::Changes;
pub use culprit_model::changes::{ChangeRequest, iso, resolve};
use culprit_model::{ResolvedEngine, Roster, error::Result, t, workload::TimelineSource};
use culprit_plans::ChangeKind;
use culprit_portable_roster::PlanView;

/// "orders: Index Seek (ix_orders) → Index Scan (ix_orders)" from Culprit's comparison of the two plans.
fn what_differs(a: PlanView<'_>, b: PlanView<'_>, roster: &Roster) -> culprit_model::error::Result<Option<String>> {
    let diff = crate::plan_io::compare(
        (a.wire(), &t!("core.plan_diff.name.plan_a")),
        (b.wire(), &t!("core.plan_diff.name.plan_b")),
        culprit_plans::CompareCatalogs::default(),
        roster,
    )?;
    Ok(diff
        .changes
        .iter()
        .find(|c| c.kind == ChangeKind::Access)
        .or_else(|| diff.changes.iter().find(|c| c.kind == ChangeKind::Operator))
        .map(|c| readable_names(&c.title)))
}

/// SQL Server names unnamed primary keys `PK__events__3213E83FAE835E88`; say "primary key" instead.
fn readable_names(text: &str) -> String {
    text.split_inclusive(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map(|part| {
            let word = part.trim_end_matches(|c: char| !(c.is_alphanumeric() || c == '_'));
            let rest = &part[word.len()..];
            let generated = word.starts_with("PK__")
                && word.rsplit("__").next().is_some_and(|h| h.len() >= 8 && h.chars().all(|c| c.is_ascii_hexdigit()));
            if generated { format!("{}{rest}", t!("engine.changes.primary_key")) } else { part.to_string() }
        })
        .collect()
}

/// Explain plan switches the source can show both plans for (Query Store), most important first.
pub(crate) async fn describe_switches(
    blocking: &crate::BlockingPool,
    changes: &mut Changes,
    provider: &dyn crate::ProviderReads,
    limit: usize,
    engine: ResolvedEngine,
    roster: &std::sync::Arc<Roster>,
    authorize: &(dyn Fn() -> Result<()> + Sync),
) -> Result<()> {
    if changes.source != TimelineSource::IntervalHistory {
        return Ok(());
    }
    let mut described = 0;
    for change in changes.queries.iter_mut() {
        if described >= limit {
            break;
        }
        let Some(switch) = change.plan_switch.as_mut() else { continue };
        if switch.what.is_some() {
            continue;
        }
        described += 1;
        authorize()?;
        let a = provider.stored_plan(&change.query_id, &switch.from).await?;
        authorize()?;
        let b = provider.stored_plan(&change.query_id, &switch.to).await?;
        let (Some(a), Some(b)) = (a, b) else {
            continue;
        };
        let before = PlanView::resolve(&a, roster)?.policy();
        let after = PlanView::resolve(&b, roster)?.policy();
        let roster = roster.clone();
        let (from_label, to_label, what) = blocking
            .run(move || {
                let a = PlanView::open(&a, before)?;
                let b = PlanView::open(&b, after)?;
                let what = what_differs(a, b, &roster)?;
                Ok((a.wire().hottest().map(|n| n.op.clone()), b.wire().hottest().map(|n| n.op.clone()), what))
            })
            .await?;
        switch.from_label = from_label;
        switch.to_label = to_label;
        switch.what = what;
        change.headline =
            culprit_model::changes::headline_in(change, engine.spec(), changes.source, changes.min_executions);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use culprit_model::changes::{ChangeRequest, resolve};
    use culprit_portable_roster::engine_ids;

    use super::*;
    use culprit_checks::history::{
        periods::{default_scan_periods, from_scans},
        trends::{Counters, QueryMeta},
    };
    use culprit_model::changes::ChangeStatus;
    use culprit_model::changes::{CompareOptions, Period, PeriodData, epoch};

    #[test]
    fn periods_default_to_the_last_half_and_its_neighbour() {
        let now = epoch("2026-10-11T12:00:00Z").unwrap();
        let (b, r) = resolve(&ChangeRequest::default(), (now - 10.0 * 3600.0, now)).unwrap();
        assert_eq!((r.start.as_str(), r.end.as_str()), ("2026-10-11T07:00:00Z", "2026-10-11T12:00:00Z"));
        assert_eq!((b.start.as_str(), b.end.as_str()), ("2026-10-11T02:00:00Z", "2026-10-11T07:00:00Z"));
        let since = ChangeRequest { since: Some("2026-10-11T10:00:00Z".into()), ..Default::default() };
        let (b, r) = resolve(&since, (now - 30.0 * 86_400.0, now)).unwrap();
        assert_eq!((b.start.as_str(), r.start.as_str()), ("2026-10-11T08:00:00Z", "2026-10-11T10:00:00Z"));
        let nonsense = ChangeRequest { since: Some("yesterday".into()), ..Default::default() };
        assert!(resolve(&nonsense, (0.0, now)).is_err());
    }

    fn counters(at: &str, total: [f64; 2], queries: &[(&str, f64, f64, Option<&str>)]) -> Counters {
        Counters {
            reference: None,
            // What an identified scan of shop's pg_stat_statements at `at` records, counting since Oct 1.
            measurement: Some(culprit_model::time::MeasurementContext {
                population: None,
                database: culprit_model::identity::DatabaseIdentity::server(
                    engine_ids::POSTGRES,
                    "shop",
                    "127.0.0.1",
                    5432,
                    None,
                ),
                source: culprit_model::time::MeasurementSource::Workload(culprit_model::WorkloadKind::StatementStats),
                scope: culprit_model::MeasurementScope::Database,
                period: culprit_model::time::MeasurementPeriod::Cumulative { observed_at: at.into(), hours: None },
                reset: culprit_model::time::ResetMarker::At("2026-10-01T00:00:00Z".into()),
            }),
            taken_at: at.into(),
            database: "shop".into(),
            total_time_ms: total[0],
            total_executions: total[1],
            queries: queries.iter().map(|(id, t, r, _)| (id.to_string(), [*t, *r])).collect(),
            meta: queries
                .iter()
                .map(|(id, _, _, shape)| {
                    let meta = QueryMeta {
                        text: format!("SELECT {id}"),
                        shape: shape.map(str::to_string),
                        hot: shape.map(|operator| culprit_checks::history::trends::PlanHotspot {
                            operator: operator.into(),
                            object: None,
                        }),
                        ..Default::default()
                    };
                    (id.to_string(), meta)
                })
                .collect(),
            evictions: None,
        }
    }

    #[test]
    fn totals_that_shrink_without_a_reset_are_a_lower_bound_not_a_restart() {
        // Weeks of totals, then entries evicted between the second and third scans: the totals shrink, the reset time
        // doesn't move. The recent period is what the statements still there grew by, not everything since the reset.
        let history = vec![
            counters("2026-10-11T00:00:00Z", [900_000.0, 50_000.0], &[("a", 100.0, 10.0, None)]),
            counters("2026-10-11T06:00:00Z", [900_300.0, 50_030.0], &[("a", 400.0, 40.0, None)]),
            counters("2026-10-11T12:00:00Z", [5_000.0, 500.0], &[("a", 700.0, 70.0, None)]),
        ];
        let (baseline, recent) = default_scan_periods(&history).unwrap();
        let data = from_scans(&history, &baseline, &recent);
        assert_eq!(data.recent_total.mean_ms, Some(10.0));
        assert!(data.recent_total.executions.is_some_and(|runs| runs < 100.0), "{:?}", data.recent_total);
        assert!(data.notes.iter().any(|n| n.contains("lower bound")), "{:?}", data.notes);
    }

    #[test]
    fn scans_give_the_same_judgement_as_query_store() {
        let history = vec![
            counters(
                "2026-10-11T00:00:00Z",
                [1000.0, 200.0],
                &[("a", 100.0, 100.0, Some("Index Scan on orders")), ("b", 50.0, 50.0, None)],
            ),
            counters(
                "2026-10-11T06:00:00Z",
                [1300.0, 400.0],
                &[("a", 300.0, 200.0, Some("Index Scan on orders")), ("b", 100.0, 100.0, None)],
            ),
            counters(
                "2026-10-11T12:00:00Z",
                [3500.0, 560.0],
                &[("a", 2300.0, 300.0, Some("Seq Scan on orders")), ("c", 40.0, 20.0, None)],
            ),
        ];
        let (baseline, recent) = default_scan_periods(&history).unwrap();
        let data = from_scans(&history, &baseline, &recent);
        assert!((data.baseline_coverage - 1.0).abs() < 1e-9);
        let changes: Changes = culprit_model::changes::compare_queries(
            "shop",
            crate::fixture_admission::fixture_engine(engine_ids::POSTGRES),
            None,
            data,
            &CompareOptions::default(),
        );
        let a = changes.queries.iter().find(|q| q.query_id == "a").unwrap();
        assert_eq!(a.status, ChangeStatus::Regressed, "2 ms → 20 ms per run");
        let switch = a.plan_switch.as_ref().expect("the captured plan changed");
        assert_eq!(switch.what.as_deref(), Some("Index Scan on orders → Seq Scan on orders"));
        assert_eq!((switch.from.as_str(), switch.to.as_str()), ("1", "2"));
        assert!(a.headline.contains("when the plan Culprit captured for it changed"), "{}", a.headline);
        // b vanished from the heaviest queries: can't tell it stopped. c appeared without a first-seen time, so how much
        // of it ran recently is unknown: it isn't listed rather than guessed.
        let status = |id: &str| changes.queries.iter().find(|q| q.query_id == id).map(|q| q.status);
        assert_eq!(status("b"), Some(ChangeStatus::NotComparable));
        assert_eq!(status("c"), None);
    }

    #[test]
    fn generated_key_names_read_as_primary_key() {
        assert_eq!(
            readable_names(
                "events: Key Lookup (PK__events__3213E83FAE835E88) → Clustered Index Scan (PK__events__3213E83FAE835E88)"
            ),
            "events: Key Lookup (primary key) → Clustered Index Scan (primary key)"
        );
        assert_eq!(readable_names("orders: Index Seek (ix_orders_status)"), "orders: Index Seek (ix_orders_status)");
    }

    #[test]
    fn a_statement_the_source_says_started_after_the_baseline_is_new() {
        let mut later = counters(
            "2026-10-11T12:00:00Z",
            [3_000.0, 600.0],
            &[("a", 300.0, 300.0, None), ("n", 2_640.0, 200.0, None)],
        );
        later.meta.get_mut("n").unwrap().first_seen = Some("2026-10-11T09:30:00Z".into());
        let history = vec![
            counters("2026-10-11T00:00:00Z", [100.0, 100.0], &[("a", 100.0, 100.0, None)]),
            counters("2026-10-11T06:00:00Z", [200.0, 200.0], &[("a", 200.0, 200.0, None)]),
            later,
        ];
        let (baseline, recent) = default_scan_periods(&history).unwrap();
        let data = from_scans(&history, &baseline, &recent);
        let n = data.queries.iter().find(|q| q.query_id == "n").expect("n ran recently");
        assert_eq!(n.untracked, None, "first seen after the baseline: new, not untracked");
        let changes: Changes = culprit_model::changes::compare_queries(
            "shop",
            crate::fixture_admission::fixture_engine(engine_ids::POSTGRES),
            None,
            data,
            &CompareOptions::default(),
        );
        let status = changes.queries.iter().find(|q| q.query_id == "n").map(|q| q.status);
        assert_eq!(status, Some(ChangeStatus::New));
    }

    #[test]
    fn empty_earlier_scans_are_not_called_untracked() {
        // Statistics were reset before the first scans: they saw nothing, then a query appeared.
        let mut later = counters("2026-10-11T12:00:00Z", [500.0, 50.0], &[("a", 500.0, 50.0, None)]);
        later.measurement.as_mut().unwrap().reset = culprit_model::time::ResetMarker::At("2026-10-11T07:00:00Z".into());
        let history = vec![
            counters("2026-10-11T00:00:00Z", [0.0, 0.0], &[]),
            counters("2026-10-11T06:00:00Z", [0.0, 0.0], &[]),
            later,
        ];
        let (baseline, recent) = default_scan_periods(&history).unwrap();
        let data = from_scans(&history, &baseline, &recent);
        let a = data.queries.iter().find(|q| q.query_id == "a").expect("a ran recently");
        let why = a.untracked.as_deref().unwrap_or_default();
        assert!(why.contains("recorded no queries at all"), "{why}");
        assert!(!why.contains("heaviest"), "{why}");
    }

    // What the periods and their notes say, word for word, as they said it before their words moved into the catalog.
    #[test]
    fn periods_and_their_notes_say_what_they_said() {
        let now = epoch("2026-10-11T12:00:00Z").unwrap();
        let error = |request: ChangeRequest| {
            let e = resolve(&request, (now - 86_400.0, now)).unwrap_err();
            format!("{} | {}", e.message, e.hint.unwrap_or_default())
        };
        assert_eq!(
            error(ChangeRequest { since: Some("yesterday".into()), ..Default::default() }),
            "`since` isn't a timestamp: yesterday | Use ISO 8601 with a time zone, e.g. 2026-10-11T14:05:00Z"
        );
        assert_eq!(
            error(ChangeRequest { since: Some("2026-10-11T13:00:00Z".into()), ..Default::default() }),
            "The recent period is empty: its start must come before its end | "
        );
        assert_eq!(
            error(ChangeRequest {
                baseline_start: Some("2026-10-11T02:00:00Z".into()),
                baseline_end: Some("2026-10-11T01:00:00Z".into()),
                ..Default::default()
            }),
            "The baseline period is empty: its start must come before its end | "
        );
        let p = Period { start: "2026-10-11T00:00:00Z".into(), end: "2026-10-11T06:00:00Z".into() };
        let few = from_scans(&[counters("2026-10-11T00:00:00Z", [1.0, 1.0], &[])], &p, &p);
        assert_eq!(
            few.notes,
            [
                "Comparing two periods needs at least three scans of this database; Culprit has 1. Scan again later (each \
              scan marks a point in time)."
            ]
        );
        assert_eq!(few.unavailable.as_deref(), Some(few.notes[0].as_str()));
        let history = vec![
            counters("2026-10-11T00:00:00Z", [900_000.0, 50_000.0], &[("a", 100.0, 10.0, None), ("b", 5.0, 5.0, None)]),
            counters("2026-10-11T06:00:00Z", [900_300.0, 50_030.0], &[("a", 400.0, 40.0, None), ("b", 9.0, 9.0, None)]),
            counters("2026-10-11T12:00:00Z", [5_000.0, 500.0], &[("a", 700.0, 70.0, None), ("c", 40.0, 20.0, None)]),
        ];
        let before = Period { start: "2026-10-10T18:00:00Z".into(), end: "2026-10-11T00:00:00Z".into() };
        let outside = from_scans(&history, &before, &before);
        assert_eq!(outside.notes, ["The scans Culprit has don't fall inside both periods; pick a longer range."]);
        let (baseline, recent) = default_scan_periods(&history).unwrap();
        let data = from_scans(&history, &baseline, &recent);
        assert_eq!(
            data.periods_from_scans.iter().chain(&data.notes).collect::<Vec<_>>(),
            [
                "Periods follow Culprit's scans: 3 scans between Sun 00:00 UTC and Sun 12:00 UTC.",
                "Between some of these scans the source's totals shrank without a reset (entries evicted or plans \
                 dropped), so those stretches count only what the statements still tracked grew by: totals there are a \
                 lower bound."
            ]
        );
        let untracked = |data: &PeriodData, id: &str| {
            data.queries.iter().find(|q| q.query_id == id).and_then(|q| q.untracked.clone()).unwrap_or_default()
        };
        assert_eq!(
            untracked(&data, "b"),
            "it's no longer among the heaviest queries Culprit tracks, and the source doesn't say when it last ran"
        );
        let late = vec![
            counters("2026-10-11T00:00:00Z", [100.0, 100.0], &[("a", 100.0, 100.0, None)]),
            counters("2026-10-11T06:00:00Z", [200.0, 200.0], &[("a", 150.0, 150.0, None), ("c", 10.0, 5.0, None)]),
            counters("2026-10-11T12:00:00Z", [300.0, 300.0], &[("a", 200.0, 200.0, None), ("c", 50.0, 25.0, None)]),
        ];
        let (baseline, recent) = default_scan_periods(&late).unwrap();
        assert_eq!(
            untracked(&from_scans(&late, &baseline, &recent), "c"),
            "Culprit's earlier scans didn't track it (it wasn't among the heaviest queries then)"
        );
        let mut reset = counters("2026-10-11T12:00:00Z", [500.0, 50.0], &[("a", 500.0, 50.0, None)]);
        reset.measurement.as_mut().unwrap().reset = culprit_model::time::ResetMarker::At("2026-10-11T07:00:00Z".into());
        let empty = vec![
            counters("2026-10-11T00:00:00Z", [0.0, 0.0], &[]),
            counters("2026-10-11T06:00:00Z", [0.0, 0.0], &[]),
            reset,
        ];
        let (baseline, recent) = default_scan_periods(&empty).unwrap();
        assert_eq!(
            untracked(&from_scans(&empty, &baseline, &recent), "a"),
            "Culprit's scans before then recorded no queries at all (the statistics were empty, for example just \
             reset), so there is nothing to compare it with"
        );
    }

    #[test]
    fn too_few_scans_say_so() {
        let history = vec![counters("2026-10-11T00:00:00Z", [1.0, 1.0], &[])];
        let p = Period { start: "2026-10-11T00:00:00Z".into(), end: "2026-10-11T06:00:00Z".into() };
        let data = from_scans(&history, &p, &p);
        assert!(data.unavailable.as_deref().is_some_and(|w| w.contains("at least three scans")));
        let changes: Changes = culprit_model::changes::compare_queries(
            "shop",
            crate::fixture_admission::fixture_engine(engine_ids::POSTGRES),
            None,
            data,
            &CompareOptions::default(),
        );
        assert!(changes.summary.starts_with("Can't compare yet."), "{}", changes.summary);
        assert!(!changes.summary.contains("No queries ran"));
    }

    #[test]
    fn period_history_retains_one_native_population_without_borrowing_neighbor_counters() {
        use culprit_model::identity::NativeIdentity;
        let mut history = Vec::new();
        for (group, hours, values) in
            [("1", [0, 6, 12], [10_000.0, 50_000.0, 100_000.0]), ("7", [1, 7, 13], [100.0, 250.0, 650.0])]
        {
            for (hour, value) in hours.into_iter().zip(values) {
                let mut point = counters(
                    &format!("2026-10-11T{hour:02}:00:00Z"),
                    [value, value],
                    &[("same-query-id", value, value, None)],
                );
                point.measurement.as_mut().unwrap().population = Some(NativeIdentity::new(group));
                history.push(point);
            }
        }
        let (baseline, recent) = default_scan_periods(&history).unwrap();
        let data = from_scans(&history, &baseline, &recent);
        assert_eq!(data.population, Some(NativeIdentity::new("7")));
        assert_eq!(data.baseline_total.executions, Some(150.0));
        assert_eq!(data.recent_total.executions, Some(400.0));
        let changes: Changes = culprit_model::changes::compare_queries(
            "shop",
            crate::fixture_admission::fixture_engine(engine_ids::POSTGRES),
            None,
            data,
            &CompareOptions::default(),
        );
        assert_eq!(changes.population, Some(NativeIdentity::new("7")));
        assert_eq!(changes.queries.len(), 1);
    }

    #[test]
    fn terminal_history_uses_the_admitted_owners_coverage_and_gap_wording() {
        use culprit_model::changes::{ChangeStatus, PeriodData, PeriodStats, QueryPeriods, compare_queries};
        let engine = crate::fixture_admission::fixture_engine(engine_ids::CLICKHOUSE);
        let query = QueryPeriods {
            query_id: "orders".into(),
            text: "SELECT 1".into(),
            baseline: None,
            recent: Some(PeriodStats::measured(100.0, 300.0)),
            ..Default::default()
        };
        let input = PeriodData {
            source: TimelineSource::TerminalQueryLog,
            population: None,
            baseline: Period { start: "2026-10-11T06:00:00Z".into(), end: "2026-10-11T10:00:00Z".into() },
            recent: Period { start: "2026-10-11T10:00:00Z".into(), end: "2026-10-11T14:00:00Z".into() },
            baseline_total: PeriodStats::measured(0.0, 0.0),
            recent_total: PeriodStats::measured(100.0, 300.0),
            baseline_coverage: 0.4,
            queries: vec![query],
            notes: vec![],
            unavailable: None,
            periods_from_scans: None,
        };
        let comparison: Changes = compare_queries(
            "shop",
            engine,
            culprit_core::native_spec(engine).terminal_history_wording(),
            input,
            &CompareOptions::default(),
        );
        assert_eq!(comparison.queries[0].status, ChangeStatus::NotComparable);
        let gap = t!("provider.clickhouse.timeline");
        assert_eq!(comparison.queries[0].reason.as_deref(), Some(gap.as_str()));
        assert_eq!(comparison.notes, [t!("provider.clickhouse.compare", share = culprit_model::format::percent(0.4))]);
    }
}

pub(crate) fn compare_in(
    connection: &str,
    engine: ResolvedEngine,
    data: culprit_model::changes::PeriodData,
    options: &culprit_model::changes::CompareOptions,
) -> Changes {
    culprit_model::changes::compare_queries(
        connection,
        engine,
        culprit_core::native_spec(engine).terminal_history_wording(),
        data,
        options,
    )
}

#[cfg(test)]
mod comparison_tests {
    use super::compare_in;
    use culprit_model::changes::{
        ChangeStatus, CompareOptions, Period, PeriodData, PeriodStats, PlanPeriods, PlanSwitch, QueryChange,
        QueryPeriods, dated_time, headline_in, run_time, short_time, times,
    };
    use culprit_model::workload::TimelineSource;
    use culprit_model::{format, t};

    #[test]
    fn unknown_periods_are_not_read_as_no_executions() {
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
        let compare = |baseline| {
            let query = QueryPeriods {
                query_id: "one-query".into(),
                baseline: Some(baseline),
                recent: Some(PeriodStats::measured(20.0, 100.0)),
                ..Default::default()
            };
            compare_in("test", engine, data(vec![query], 1.0), &CompareOptions::default())
        };
        let unknown = compare(PeriodStats::new(None, Some(0.0)));
        assert_eq!(unknown.queries[0].status, ChangeStatus::NotComparable);
        assert_eq!(unknown.queries[0].baseline.as_ref().unwrap().total_ms, Some(0.0));
        let no_time = compare(PeriodStats::new(Some(20.0), None));
        assert_eq!(no_time.queries[0].status, ChangeStatus::NotComparable);
        let zero = compare(PeriodStats::measured(0.0, 0.0));
        assert_eq!(zero.queries[0].status, ChangeStatus::New);
    }

    fn stats(runs: f64, mean: f64) -> PeriodStats {
        PeriodStats::measured(runs, runs * mean)
    }

    fn data(queries: Vec<QueryPeriods>, coverage: f64) -> PeriodData {
        let mut baseline_total = PeriodStats::measured(0.0, 0.0);
        let mut recent_total = PeriodStats::measured(0.0, 0.0);
        for q in &queries {
            if let Some(b) = &q.baseline {
                baseline_total.add(b);
            }
            if let Some(r) = &q.recent {
                recent_total.add(r);
            }
        }
        PeriodData {
            source: TimelineSource::IntervalHistory,
            population: None,
            baseline: Period { start: "2026-10-11T06:00:00Z".into(), end: "2026-10-11T10:00:00Z".into() },
            recent: Period { start: "2026-10-11T10:00:00Z".into(), end: "2026-10-11T14:00:00Z".into() },
            baseline_total,
            recent_total,
            baseline_coverage: coverage,
            queries,
            notes: vec![],
            unavailable: None,
            periods_from_scans: None,
        }
    }

    fn query(id: &str, b: Option<PeriodStats>, r: Option<PeriodStats>) -> QueryPeriods {
        QueryPeriods { query_id: id.into(), text: "SELECT 1".into(), baseline: b, recent: r, ..Default::default() }
    }

    #[test]
    fn terminal_history_uses_the_admitted_owners_coverage_and_gap_wording() {
        let roster =
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
        let engine = roster.require(&culprit_portable_roster::engine_ids::CLICKHOUSE).unwrap();
        let mut input = data(vec![query("orders", None, Some(stats(100.0, 3.0)))], 0.4);
        input.source = TimelineSource::TerminalQueryLog;
        let comparison = compare_in("shop", engine, input, &CompareOptions::default());
        assert_eq!(comparison.queries[0].status, ChangeStatus::NotComparable);
        let gap = t!("provider.clickhouse.timeline");
        assert_eq!(comparison.queries[0].reason.as_deref(), Some(gap.as_str()));
        assert_eq!(comparison.notes, [t!("provider.clickhouse.compare", share = format::percent(0.4))]);
    }

    #[test]
    fn scoped_comparison_and_headline_match_saved_for_each_engine() {
        let answers = [
            r#""Got 40× slower (2.0 ms → 80 ms per run).""#,
            r#"Changes { connection: "shop", engine: EngineId("mssql"), source: IntervalHistory, population: None, baseline: Period { start: "2026-10-11T06:00:00Z", end: "2026-10-11T10:00:00Z" }, recent: Period { start: "2026-10-11T10:00:00Z", end: "2026-10-11T14:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower.", queries: [QueryChange { query_id: "orders", text: "SELECT 1", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run).", reason: None, context: [] }], unchanged: 0, notes: [], periods_from_scans: None, events: [] }"#,
            r#"Changes { connection: "shop", engine: EngineId("postgres"), source: IntervalHistory, population: None, baseline: Period { start: "2026-10-11T06:00:00Z", end: "2026-10-11T10:00:00Z" }, recent: Period { start: "2026-10-11T10:00:00Z", end: "2026-10-11T14:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower.", queries: [QueryChange { query_id: "orders", text: "SELECT 1", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run).", reason: None, context: [] }], unchanged: 0, notes: [], periods_from_scans: None, events: [] }"#,
            r#"Changes { connection: "shop", engine: EngineId("yugabyte"), source: IntervalHistory, population: None, baseline: Period { start: "2026-10-11T06:00:00Z", end: "2026-10-11T10:00:00Z" }, recent: Period { start: "2026-10-11T10:00:00Z", end: "2026-10-11T14:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower.", queries: [QueryChange { query_id: "orders", text: "SELECT 1", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run).", reason: None, context: [] }], unchanged: 0, notes: [], periods_from_scans: None, events: [] }"#,
            r#"Changes { connection: "shop", engine: EngineId("mysql"), source: IntervalHistory, population: None, baseline: Period { start: "2026-10-11T06:00:00Z", end: "2026-10-11T10:00:00Z" }, recent: Period { start: "2026-10-11T10:00:00Z", end: "2026-10-11T14:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower.", queries: [QueryChange { query_id: "orders", text: "SELECT 1", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run).", reason: None, context: [] }], unchanged: 0, notes: [], periods_from_scans: None, events: [] }"#,
            r#"Changes { connection: "shop", engine: EngineId("sqlite"), source: IntervalHistory, population: None, baseline: Period { start: "2026-10-11T06:00:00Z", end: "2026-10-11T10:00:00Z" }, recent: Period { start: "2026-10-11T10:00:00Z", end: "2026-10-11T14:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower.", queries: [QueryChange { query_id: "orders", text: "SELECT 1", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run).", reason: None, context: [] }], unchanged: 0, notes: [], periods_from_scans: None, events: [] }"#,
            r#"Changes { connection: "shop", engine: EngineId("clickhouse"), source: IntervalHistory, population: None, baseline: Period { start: "2026-10-11T06:00:00Z", end: "2026-10-11T10:00:00Z" }, recent: Period { start: "2026-10-11T10:00:00Z", end: "2026-10-11T14:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower.", queries: [QueryChange { query_id: "orders", text: "SELECT 1", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run).", reason: None, context: [] }], unchanged: 0, notes: [], periods_from_scans: None, events: [] }"#,
        ];
        let mut expected = [0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6].into_iter().map(|index| answers[index]);
        let periods = data(vec![query("orders", Some(stats(100.0, 2.0)), Some(stats(100.0, 80.0)))], 1.0);
        let options = CompareOptions::default();
        for owner in culprit_portable_roster::builtin_roster().engines() {
            let scoped = compare_in("shop", owner, periods.clone(), &options);
            assert_eq!(
                format!("{:?}", headline_in(&scoped.queries[0], owner.spec(), scoped.source, scoped.min_executions)),
                expected.next().unwrap()
            );
            assert_eq!(format!("{:?}", scoped), expected.next().unwrap(), "{:?}", owner.id());
        }
        assert!(expected.next().is_none());
    }

    #[test]
    fn statuses_follow_the_rules() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let changes = compare_in(
            "shop",
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
            data(
                vec![
                    query("slower", Some(stats(100.0, 2.0)), Some(stats(120.0, 8.2))),
                    query("faster", Some(stats(100.0, 40.0)), Some(stats(100.0, 16.0))),
                    query("same", Some(stats(100.0, 5.0)), Some(stats(100.0, 5.5))),
                    query("new", None, Some(stats(50.0, 3.0))),
                    query("gone", Some(stats(50.0, 3.0)), None),
                    query("few", Some(stats(3.0, 3.0)), Some(stats(500.0, 30.0))),
                    query("tiny", Some(stats(100.0, 0.01)), Some(stats(100.0, 0.05))),
                    query("blip", Some(stats(2.0, 3.0)), None),
                ],
                1.0,
            ),
            &CompareOptions::default(),
        );
        let status = |id: &str| changes.queries.iter().find(|q| q.query_id == id).map(|q| q.status);
        assert_eq!(status("slower"), Some(ChangeStatus::Regressed));
        assert_eq!(status("faster"), Some(ChangeStatus::Improved));
        assert_eq!(status("same"), Some(ChangeStatus::Unchanged));
        assert_eq!(status("new"), Some(ChangeStatus::New));
        assert_eq!(status("gone"), Some(ChangeStatus::Stopped));
        assert_eq!(status("few"), Some(ChangeStatus::LowSample), "3 runs before is too few");
        assert_eq!(status("tiny"), Some(ChangeStatus::Unchanged), "5× of 0.01 ms is noise");
        assert_eq!(status("blip"), None);
        assert_eq!(changes.queries[0].query_id, "slower", "regressions come first");
        assert_eq!(changes.unchanged, 2);
        assert_eq!(changes.queries[0].headline, "Got 4.1× slower (2.0 ms → 8.2 ms per run).");
        assert!(changes.summary.contains("1 query got slower"), "{}", changes.summary);
    }

    #[test]
    fn a_missing_baseline_is_never_zero() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let only_recent = vec![query("new", None, Some(stats(50.0, 3.0)))];
        let changes = compare_in(
            "shop",
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
            data(only_recent, 0.2),
            &CompareOptions::default(),
        );
        assert_eq!(changes.queries[0].status, ChangeStatus::NotComparable);
        assert!(changes.notes[0].contains("20%"), "{:?}", changes.notes);
    }

    #[test]
    fn untracked_queries_are_not_comparable() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let mut q = query("seen-late", None, Some(stats(80.0, 3.0)));
        q.untracked = Some("Culprit's earlier scans didn't track it".into());
        let changes = compare_in(
            "shop",
            roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap(),
            data(vec![q], 1.0),
            &CompareOptions::default(),
        );
        assert_eq!(changes.queries[0].status, ChangeStatus::NotComparable);
        assert!(changes.queries[0].headline.contains("didn't track it"), "{}", changes.queries[0].headline);
    }

    #[test]
    fn short_periods_report_what_was_measured() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let mut d = data(vec![query("q", Some(stats(100.0, 1.0)), Some(stats(100.0, 3.0)))], 1.0);
        d.baseline = Period { start: "2026-10-11T10:00:00Z".into(), end: "2026-10-11T10:00:02Z".into() };
        d.recent = Period { start: "2026-10-11T10:00:02Z".into(), end: "2026-10-11T10:00:05Z".into() };
        let changes = compare_in(
            "shop",
            roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap(),
            d,
            &CompareOptions::default(),
        );
        assert!(changes.summary.contains("for the time covered"), "{}", changes.summary);
        assert!(!changes.summary.contains("per hour"), "{}", changes.summary);
    }

    // What a comparison says about every kind of query and the whole workload, word for word: from locales/en.json.
    #[test]
    fn changes_say_what_happened_in_english() {
        let roster = culprit_portable_roster::builtin_roster();
        let postgres = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let mut out = Vec::new();
        for status in [
            ChangeStatus::Regressed,
            ChangeStatus::New,
            ChangeStatus::Improved,
            ChangeStatus::Stopped,
            ChangeStatus::LowSample,
            ChangeStatus::NotComparable,
            ChangeStatus::Unchanged,
        ] {
            out.push(format!("{status:?}: {}", status.label()));
        }
        let change = |status, b: Option<PeriodStats>, r: Option<PeriodStats>, ratio: Option<f64>| QueryChange {
            query_id: "q".into(),
            text: "SELECT 1".into(),
            object_name: None,
            status,
            baseline: b,
            recent: r,
            ratio,
            impact_ms: 0.0,
            recent_share: 0.123,
            plan_switch: None,
            same_plan: false,
            headline: String::new(),
            reason: None,
            context: vec![],
        };
        let switch = |at: Option<&str>, what: Option<&str>| PlanSwitch {
            from: "815".into(),
            to: "685".into(),
            from_label: None,
            to_label: None,
            at: at.map(str::to_string),
            what: what.map(str::to_string),
        };
        let (b, r) = (Some(stats(100.0, 2.0)), Some(stats(1500.0, 0.4)));
        let mut cases = vec![
            change(ChangeStatus::Regressed, b.clone(), r.clone(), Some(4.13)),
            change(ChangeStatus::Regressed, b.clone(), r.clone(), Some(41.3)),
            change(ChangeStatus::Regressed, b.clone(), r.clone(), None),
            QueryChange { same_plan: true, ..change(ChangeStatus::Regressed, b.clone(), r.clone(), Some(2.0)) },
            change(ChangeStatus::Improved, b.clone(), r.clone(), Some(0.2)),
            change(ChangeStatus::Improved, b.clone(), r.clone(), None),
            change(ChangeStatus::New, None, r.clone(), None),
            change(ChangeStatus::Stopped, Some(stats(1.0, 2.0)), None, None),
            change(ChangeStatus::Stopped, Some(stats(2.0, 2.0)), None, None),
            change(ChangeStatus::Stopped, Some(stats(1240.0, 0.004)), None, None),
            change(ChangeStatus::LowSample, Some(stats(3.0, 2.0)), r.clone(), None),
            change(ChangeStatus::LowSample, None, None, None),
            change(ChangeStatus::NotComparable, Some(stats(30.0, 2.0)), None, None),
            change(ChangeStatus::NotComparable, None, r.clone(), None),
            QueryChange {
                reason: Some("Query Store has no data for the baseline period".into()),
                ..change(ChangeStatus::NotComparable, None, Some(stats(1.0, 2.0)), None)
            },
            change(ChangeStatus::Unchanged, b.clone(), Some(stats(100.0, 2_500.0)), Some(1.0)),
            change(ChangeStatus::Unchanged, None, None, None),
        ];
        for (at, what) in [(Some("2026-10-13T14:05:00Z"), Some("Index Seek → Index Scan")), (None, None)] {
            for status in [ChangeStatus::Regressed, ChangeStatus::Improved] {
                let ratio = if status == ChangeStatus::Regressed { 3.0 } else { 0.5 };
                cases.push(QueryChange {
                    plan_switch: Some(switch(at, what)),
                    ..change(status, b.clone(), r.clone(), Some(ratio))
                });
            }
        }
        for (engine, source) in [
            (culprit_portable_roster::engine_ids::MSSQL, TimelineSource::IntervalHistory),
            (culprit_portable_roster::engine_ids::POSTGRES, TimelineSource::Scans),
            (culprit_portable_roster::engine_ids::MYSQL, TimelineSource::SlowLog),
        ] {
            for c in &cases {
                out.push(format!(
                    "{engine:?} {source:?} {:?}: {}",
                    c.status,
                    culprit_model::changes::headline_in(c, roster.require(&engine).unwrap().spec(), source, 10.0)
                ));
            }
        }
        // The whole workload, with each source's coverage and each trend.
        for (engine, source) in [
            (culprit_portable_roster::engine_ids::MSSQL, TimelineSource::IntervalHistory),
            (culprit_portable_roster::engine_ids::POSTGRES, TimelineSource::Scans),
            (culprit_portable_roster::engine_ids::MYSQL, TimelineSource::SlowLog),
        ] {
            let mut d = data(vec![query("q", Some(stats(100.0, 1.0)), Some(stats(100.0, 3.0)))], 0.4);
            d.source = source;
            let c = compare_in("shop", roster.require(&engine).unwrap(), d, &CompareOptions::default());
            out.push(format!("{source:?}: {} | {}", c.summary, c.notes.join(" | ")));
        }
        let mut d = data(vec![], 1.0);
        d.unavailable = Some("Culprit has one scan in the baseline period; it needs two.".into());
        out.push(compare_in("shop", postgres, d, &CompareOptions::default()).summary);
        out.push(compare_in("shop", postgres, data(vec![], 1.0), &CompareOptions::default()).summary);
        let only_recent = vec![query("n", None, Some(stats(100.0, 3.0)))];
        out.push(compare_in("shop", postgres, data(only_recent, 1.0), &CompareOptions::default()).summary);
        let mut queries = vec![
            query("s1", Some(stats(100.0, 2.0)), Some(stats(100.0, 8.0))),
            query("s2", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0))),
            query("f1", Some(stats(100.0, 40.0)), Some(stats(100.0, 10.0))),
            query("n1", None, Some(stats(100.0, 3.0))),
        ];
        out.push(compare_in("shop", postgres, data(queries.clone(), 1.0), &CompareOptions::default()).summary);
        queries.push(query("n2", None, Some(stats(100.0, 3.0))));
        queries.remove(1);
        out.push(compare_in("shop", postgres, data(queries.clone(), 1.0), &CompareOptions::default()).summary);
        let falls = vec![query("f", Some(stats(100.0, 40.0)), Some(stats(100.0, 4.0)))];
        out.push(compare_in("shop", postgres, data(falls, 1.0), &CompareOptions::default()).summary);
        let steady = vec![query("u", Some(stats(100.0, 4.0)), Some(stats(100.0, 4.2)))];
        out.push(compare_in("shop", postgres, data(steady, 1.0), &CompareOptions::default()).summary);
        let mut short = data(vec![query("q", Some(stats(100.0, 1.0)), Some(stats(100.0, 3.0)))], 1.0);
        short.baseline = Period { start: "2026-10-11T10:00:00Z".into(), end: "2026-10-11T10:00:02Z".into() };
        short.recent = Period { start: "2026-10-11T10:00:02Z".into(), end: "2026-10-11T10:40:05Z".into() };
        out.push(compare_in("shop", postgres, short, &CompareOptions::default()).summary);
        for ms in [0.004, 0.5, 5.0, 50.0, 5_000.0] {
            out.push(format!("{ms}: {}", run_time(ms)));
        }
        for iso in ["2026-10-13T14:05:00Z", "2026-01-04T08:00:00+02:00", "not a time"] {
            out.push(format!("{iso}: {} | {}", short_time(iso), dated_time(iso)));
        }
        out.push(format!("{} {} {}", times(4.13), times(41.3), times(1.0)));
        let got = out.join("\n");
        assert_eq!(
            got,
            r#"Regressed: Got slower
New: New
Improved: Got faster
Stopped: Stopped running
LowSample: Too few runs
NotComparable: Not comparable
Unchanged: About the same
EngineId("mssql") IntervalHistory Regressed: Got 4.1× slower (2.0 ms → 0.40 ms per run).
EngineId("mssql") IntervalHistory Regressed: Got 41× slower (2.0 ms → 0.40 ms per run).
EngineId("mssql") IntervalHistory Regressed: Got much slower (2.0 ms → 0.40 ms per run).
EngineId("mssql") IntervalHistory Regressed: Got 2.0× slower (2.0 ms → 0.40 ms per run) with the same plan: more data, blocking or a busier server.
EngineId("mssql") IntervalHistory Improved: Got 5.0× faster (2.0 ms → 0.40 ms per run).
EngineId("mssql") IntervalHistory Improved: Got  faster (2.0 ms → 0.40 ms per run).
EngineId("mssql") IntervalHistory New: Started running: 1.5K runs averaging 0.40 ms, 12% of recent database time.
EngineId("mssql") IntervalHistory Stopped: Stopped running: it ran once before, averaging 2.0 ms.
EngineId("mssql") IntervalHistory Stopped: Stopped running: it ran twice before, averaging 2.0 ms.
EngineId("mssql") IntervalHistory Stopped: Stopped running: it ran 1.2K times before, averaging 4 µs.
EngineId("mssql") IntervalHistory LowSample: Too few runs to compare: 3 before and 1.5K after (Culprit needs 10 in each).
EngineId("mssql") IntervalHistory LowSample: Too few runs to compare: 0 before and 0 after (Culprit needs 10 in each).
EngineId("mssql") IntervalHistory NotComparable: Ran 30 times before; can't tell whether it still runs: there is no data for the other period.
EngineId("mssql") IntervalHistory NotComparable: Ran 1.5K times recently, but can't be compared: there is no data for the other period.
EngineId("mssql") IntervalHistory NotComparable: Ran once recently, but can't be compared: Query Store has no data for the baseline period.
EngineId("mssql") IntervalHistory Unchanged: About the same (2.0 ms → 2.5 s per run).
EngineId("mssql") IntervalHistory Unchanged: About the same
EngineId("mssql") IntervalHistory Regressed: Got 3.0× slower (2.0 ms → 0.40 ms per run) on Tue 14:05 UTC, when SQL Server switched from plan 815 to plan 685 (Index Seek → Index Scan).
EngineId("mssql") IntervalHistory Improved: Got 2.0× faster (2.0 ms → 0.40 ms per run) on Tue 14:05 UTC, when SQL Server switched from plan 815 to plan 685 (Index Seek → Index Scan).
EngineId("mssql") IntervalHistory Regressed: Got 3.0× slower (2.0 ms → 0.40 ms per run), when SQL Server switched from plan 815 to plan 685.
EngineId("mssql") IntervalHistory Improved: Got 2.0× faster (2.0 ms → 0.40 ms per run), when SQL Server switched from plan 815 to plan 685.
EngineId("postgres") Scans Regressed: Got 4.1× slower (2.0 ms → 0.40 ms per run).
EngineId("postgres") Scans Regressed: Got 41× slower (2.0 ms → 0.40 ms per run).
EngineId("postgres") Scans Regressed: Got much slower (2.0 ms → 0.40 ms per run).
EngineId("postgres") Scans Regressed: Got 2.0× slower (2.0 ms → 0.40 ms per run) with the same estimated plan: more data, blocking or a busier server.
EngineId("postgres") Scans Improved: Got 5.0× faster (2.0 ms → 0.40 ms per run).
EngineId("postgres") Scans Improved: Got  faster (2.0 ms → 0.40 ms per run).
EngineId("postgres") Scans New: Started running: 1.5K runs averaging 0.40 ms, 12% of recent database time.
EngineId("postgres") Scans Stopped: Stopped running: it ran once before, averaging 2.0 ms.
EngineId("postgres") Scans Stopped: Stopped running: it ran twice before, averaging 2.0 ms.
EngineId("postgres") Scans Stopped: Stopped running: it ran 1.2K times before, averaging 4 µs.
EngineId("postgres") Scans LowSample: Too few runs to compare: 3 before and 1.5K after (Culprit needs 10 in each).
EngineId("postgres") Scans LowSample: Too few runs to compare: 0 before and 0 after (Culprit needs 10 in each).
EngineId("postgres") Scans NotComparable: Ran 30 times before; can't tell whether it still runs: there is no data for the other period.
EngineId("postgres") Scans NotComparable: Ran 1.5K times recently, but can't be compared: there is no data for the other period.
EngineId("postgres") Scans NotComparable: Ran once recently, but can't be compared: Query Store has no data for the baseline period.
EngineId("postgres") Scans Unchanged: About the same (2.0 ms → 2.5 s per run).
EngineId("postgres") Scans Unchanged: About the same
EngineId("postgres") Scans Regressed: Got 3.0× slower (2.0 ms → 0.40 ms per run) on Tue 14:05 UTC, when the plan Culprit captured for it changed (Index Seek → Index Scan).
EngineId("postgres") Scans Improved: Got 2.0× faster (2.0 ms → 0.40 ms per run) on Tue 14:05 UTC, when the plan Culprit captured for it changed (Index Seek → Index Scan).
EngineId("postgres") Scans Regressed: Got 3.0× slower (2.0 ms → 0.40 ms per run), when the plan Culprit captured for it changed.
EngineId("postgres") Scans Improved: Got 2.0× faster (2.0 ms → 0.40 ms per run), when the plan Culprit captured for it changed.
EngineId("mysql") SlowLog Regressed: Got 4.1× slower (2.0 ms → 0.40 ms per run).
EngineId("mysql") SlowLog Regressed: Got 41× slower (2.0 ms → 0.40 ms per run).
EngineId("mysql") SlowLog Regressed: Got much slower (2.0 ms → 0.40 ms per run).
EngineId("mysql") SlowLog Regressed: Got 2.0× slower (2.0 ms → 0.40 ms per run) with the same plan: more data, blocking or a busier server.
EngineId("mysql") SlowLog Improved: Got 5.0× faster (2.0 ms → 0.40 ms per run).
EngineId("mysql") SlowLog Improved: Got  faster (2.0 ms → 0.40 ms per run).
EngineId("mysql") SlowLog New: Started running: 1.5K runs averaging 0.40 ms, 12% of recent database time.
EngineId("mysql") SlowLog Stopped: Stopped running: it ran once before, averaging 2.0 ms.
EngineId("mysql") SlowLog Stopped: Stopped running: it ran twice before, averaging 2.0 ms.
EngineId("mysql") SlowLog Stopped: Stopped running: it ran 1.2K times before, averaging 4 µs.
EngineId("mysql") SlowLog LowSample: Too few runs to compare: 3 before and 1.5K after (Culprit needs 10 in each).
EngineId("mysql") SlowLog LowSample: Too few runs to compare: 0 before and 0 after (Culprit needs 10 in each).
EngineId("mysql") SlowLog NotComparable: Ran 30 times before; can't tell whether it still runs: there is no data for the other period.
EngineId("mysql") SlowLog NotComparable: Ran 1.5K times recently, but can't be compared: there is no data for the other period.
EngineId("mysql") SlowLog NotComparable: Ran once recently, but can't be compared: Query Store has no data for the baseline period.
EngineId("mysql") SlowLog Unchanged: About the same (2.0 ms → 2.5 s per run).
EngineId("mysql") SlowLog Unchanged: About the same
EngineId("mysql") SlowLog Regressed: Got 3.0× slower (2.0 ms → 0.40 ms per run) on Tue 14:05 UTC, when the plan Culprit captured for it changed (Index Seek → Index Scan).
EngineId("mysql") SlowLog Improved: Got 2.0× faster (2.0 ms → 0.40 ms per run) on Tue 14:05 UTC, when the plan Culprit captured for it changed (Index Seek → Index Scan).
EngineId("mysql") SlowLog Regressed: Got 3.0× slower (2.0 ms → 0.40 ms per run), when the plan Culprit captured for it changed.
EngineId("mysql") SlowLog Improved: Got 2.0× faster (2.0 ms → 0.40 ms per run), when the plan Culprit captured for it changed.
IntervalHistory: Database time per hour rose 3.0×: 25 ms → 75 ms. 1 query got slower. | Query Store has data for 40% of the baseline period; queries missing from it may not have been recorded.
Scans: Database time per hour rose 3.0×: 25 ms → 75 ms. 1 query got slower. | Culprit's scans cover 40% of the baseline period; it follows the scans it has.
SlowLog: Database time per hour rose 3.0×: 25 ms → 75 ms. 1 query got slower. | The slow query log covers 40% of the baseline period; statements missing from it may not have been logged.
Can't compare yet. Culprit has one scan in the baseline period; it needs two.
No queries ran in the recent period. No query changed by more than the threshold.
Database time per hour: 75 ms recently; nothing to compare it with before. 1 query is new.
Database time per hour fell to 68%: 1.1 s → 750 ms. 2 queries got slower, 1 query is new and 1 query got faster.
Database time per hour fell to 57%: 1.1 s → 600 ms. 1 query got slower, 2 queries are new and 1 query got faster.
Database time per hour fell to 10%: 1.0 s → 100 ms. 1 query got faster.
Database time per hour stayed about the same: 100 ms → 105 ms. No query changed by more than the threshold.
Database time fell to <1% for the time covered: 100 ms over 2.0 s before, 300 ms over 40 min since. 1 query got slower.
0.004: 4 µs
0.5: 0.50 ms
5: 5.0 ms
50: 50 ms
5000: 5.0 s
2026-10-13T14:05:00Z: Tue 14:05 UTC | Tue Oct 13 14:05 UTC
2026-01-04T08:00:00+02:00: Sun 06:00 UTC | Sun Jan 4 06:00 UTC
not a time: not a time | not a time
4.1× 41× 1.0×"#
        );
    }

    #[test]
    fn plan_switches_are_named() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let mssql = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let mut q = query("q", Some(stats(100.0, 2.0)), Some(stats(100.0, 8.6)));
        q.plans = vec![
            PlanPeriods {
                id: "815".into(),
                label: Some("Index Seek on customers".into()),
                baseline: Some(stats(100.0, 2.0)),
                recent: Some(stats(5.0, 2.0)),
                first_recent: None,
            },
            PlanPeriods {
                id: "685".into(),
                label: Some("Index Scan on customers".into()),
                baseline: None,
                recent: Some(stats(95.0, 9.0)),
                first_recent: Some("2026-10-13T14:05:00Z".into()),
            },
        ];
        let changes = compare_in("shop", mssql, data(vec![q], 1.0), &CompareOptions::default());
        assert_eq!(
            changes.queries[0].headline,
            "Got 4.3× slower (2.0 ms → 8.6 ms per run) on Tue 14:05 UTC, when SQL Server switched from plan 815 to plan 685 (Index Seek on customers → Index Scan on customers)."
        );
        let mut same = query("s", Some(stats(100.0, 2.0)), Some(stats(100.0, 8.0)));
        same.plans = vec![PlanPeriods {
            id: "1".into(),
            baseline: Some(stats(100.0, 2.0)),
            recent: Some(stats(100.0, 8.0)),
            ..Default::default()
        }];
        let changes = compare_in("shop", mssql, data(vec![same], 1.0), &CompareOptions::default());
        assert!(changes.queries[0].same_plan);
        assert!(changes.queries[0].headline.contains("with the same plan"));
    }

    #[test]
    fn native_intervals_keep_their_own_unobserved_query_and_coverage_meaning() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let mut measured = data(vec![query("unobserved", None, Some(stats(100.0, 3.0)))], 0.4);
        measured.source = TimelineSource::NativeIntervals;
        let changes = compare_in(
            "",
            roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap(),
            measured,
            &CompareOptions::default(),
        );
        assert_eq!(changes.source, TimelineSource::NativeIntervals);
        let [query] = changes.queries.as_slice() else { panic!() };
        assert_eq!(query.status, ChangeStatus::NotComparable);
        assert_eq!(query.reason.as_deref(), Some(t!("core.changes.reason.native_intervals").as_str()));
        assert_eq!(changes.notes, [t!("core.changes.coverage.native_intervals", share = format::percent(0.4))]);
        assert!(
            !changes.notes.iter().any(|note| note == &t!("core.changes.coverage.scans", share = format::percent(0.4)))
        );
    }
}
