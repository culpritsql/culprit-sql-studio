//! "What changed" between two periods: which periods, and where the numbers come from. Query Store answers from its
//! own intervals; sources that only keep running totals (pg_stat_statements, performance_schema) answer from the
//! differences between Culprit's earlier scans, snapped to the scans it has.

use culprit_core::{Changes, engines::PlanView};
pub use culprit_model::changes::{ChangeRequest, iso, resolve};
use culprit_model::{ResolvedEngine, Roster, error::Result, t, workload::TimelineSource};
use culprit_plans::ChangeKind;
#[cfg(test)]
use culprit_portable_roster::engine_ids;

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
    provider: &dyn culprit_core::Provider,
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
    use culprit_model::{
        changes::{ChangeRequest, resolve},
        t,
    };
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
        let changes = culprit_core::changes::compare_in(
            "shop",
            crate::fixture_admission::fixture_engine(engine_ids::POSTGRES),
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
        let changes = culprit_core::changes::compare_in(
            "shop",
            crate::fixture_admission::fixture_engine(engine_ids::POSTGRES),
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
        let changes = culprit_core::changes::compare_in(
            "shop",
            crate::fixture_admission::fixture_engine(engine_ids::POSTGRES),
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
        let changes = culprit_core::changes::compare_in(
            "shop",
            crate::fixture_admission::fixture_engine(engine_ids::POSTGRES),
            data,
            &CompareOptions::default(),
        );
        assert_eq!(changes.population, Some(NativeIdentity::new("7")));
        assert_eq!(changes.queries.len(), 1);
    }
}
