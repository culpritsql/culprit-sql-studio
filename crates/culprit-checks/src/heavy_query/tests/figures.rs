//! The figures beside a heavy statement: over which time each is said, and from which value on.
use super::*;
use crate::heavy_query::fix::{heavy_remedy, operator_fix, scan_step};
use crate::tests::over_a_day_of_scans;
use culprit_model::time::WorkloadKind;

const UPDATE: &str = "UPDATE app.orders SET note = $1 WHERE id = $2";

/// A statement that ran 1,000 times for 10 ms in ten days, and what a day of Culprit's scans measured of it.
fn scanned(text: &str, runs: f64, mean_ms: f64, others: f64, change: fn(&mut QueryStat)) -> ScanFixture {
    let scan = one(text, |q| {
        (q.executions, q.total_time_ms, q.mean_time_ms) = (1_000.0, 10_000.0, 10.0);
        change(q);
    });
    over_a_day_of_scans(scan, runs, mean_ms, others)
}

/// Totals that go back further than Culprit's scans are said beside them only where the two differ twofold, and never
/// for a statement that ran mostly in these scans.
#[test]
fn a_total_is_repeated_only_where_the_scans_differ() {
    let repeated = |runs, mean_ms, others| {
        let labels = told(scanned(READ, runs, mean_ms, others, |_| {})).metric_labels;
        ["Share of database time", "Runs per day", "Average duration"].map(|what| {
            labels.iter().any(|label| label.starts_with(what) && label.contains(" over ") && !label.ends_with("scans"))
        })
    };
    assert_eq!(repeated(100.0, 10.0, 0.0), [false, false, false]);
    assert_eq!(repeated(100.0, 10.0, 19_000.0), [true, false, false]);
    assert_eq!(repeated(200.0, 10.0, 0.0), [false, true, false]);
    assert_eq!(repeated(100.0, 20.0, 0.0), [false, false, true]);
    assert_eq!(repeated(500.0, 20.0, 19_000.0), [false, false, false], "half of all its runs");
}

/// Runs are said a day from one a day on, unless they all came at once.
#[test]
fn runs_in_scans_are_a_rate_from_one_a_day() {
    let rate = |runs, change: fn(&mut QueryStat)| {
        let labels = told(scanned(READ, runs, 10.0, 0.0, change)).metric_labels;
        let says = |what: &str| labels.iter().any(|label| label == what);
        let repeated = labels.iter().any(|label| label.starts_with("Runs per day over") && !label.ends_with("scans"));
        (says("Runs per day over Culprit's scans"), says("Runs over Culprit's scans"), repeated)
    };
    assert_eq!(rate(1.0, |_| {}), (true, false, true));
    assert_eq!(rate(0.9, |_| {}), (false, true, true));
    let hour: fn(&mut QueryStat) = |q| {
        (q.first_seen, q.last_seen) = (Some("2026-10-11T02:00:00Z".into()), Some("2026-10-11T03:00:00Z".into()));
    };
    assert_eq!(rate(300.0, |_| {}), (true, false, true));
    assert_eq!(rate(300.0, hour), (false, true, false));
}

#[test]
fn a_slow_log_knows_only_the_runs_it_logged() {
    let said = |kind| {
        let scan = one(READ, |_| {}).workload(|workload| workload.kind = Some(kind));
        decided(scan, None, |cx, case| {
            let words = render(cx, case);
            (words.impact_label, words.metric_labels[0].clone(), time_noun(cx.snapshot.workload.as_ref()))
        })
    };
    let (impact, label, time) = said(WorkloadKind::SlowLog);
    assert!(impact.ends_with("of logged-run time"), "{impact}");
    assert_eq!((label.as_str(), time.as_str()), ("Share of logged-run time", "logged-run time"));
    let (impact, label, time) = said(WorkloadKind::StatementStats);
    assert!(!impact.contains("logged"), "{impact}");
    assert_eq!((label.as_str(), time.as_str()), ("Share of database time", "database time"));
}

/// Nobody knows how often a statement runs from less than a day.
#[test]
fn runs_are_counted_only_over_a_day_or_more() {
    let runs = |hours: f64, executions: f64| {
        let scan = one(READ, |q| q.executions = executions).workload(|workload| workload.window_hours = Some(hours));
        told(scan).metric_labels.into_iter().find(|label| label.starts_with("Runs"))
    };
    assert_eq!(runs(19.0, 1_000.0), None);
    assert_eq!(runs(20.0, 1_000.0).as_deref(), Some("Runs per day"));
    assert_eq!(runs(240.0, 9.0).as_deref(), Some("Runs"));
}

/// A run that returns less than a row is told by its fraction, and by all its runs once two decimals can't show it.
#[test]
fn a_fraction_of_a_row_is_put_in_words() {
    let rows = |total: f64| {
        let said = told(one(READ, |q| q.rows = Some(total)));
        let at = said.metric_labels.iter().position(|label| label.starts_with("Rows returned")).unwrap();
        (said.metric_labels[at].ends_with("per run"), said.metric_texts[at].clone())
    };
    assert_eq!(rows(0.0), (true, None));
    assert_eq!(rows(49.0), (false, Some("49 rows in 1.0K runs".into())));
    assert_eq!(rows(50.0), (true, Some("0.05".into())));
    assert_eq!(rows(500.0), (true, Some("0.5".into())));
    assert_eq!(rows(1_000.0), (true, None));
}

#[test]
fn a_figure_keeps_the_unit_it_was_counted_in() {
    let units = |profile, change: fn(&mut QueryStat)| {
        decided(ScanFixture::of(profile).query("q", READ, change), None, |_, case| {
            let unit = |figure: &metrics::Measurement| match figure.evidence().value {
                MetricValue::Number { value: 5.0, unit } => Some(unit),
                _ => None,
            };
            case.metrics.iter().find_map(unit)
        })
    };
    let reads: fn(&mut QueryStat) = |q| q.logical_reads = Some(5_000.0);
    assert_eq!(units(&WEIGHS_PLANS, reads), Some(Unit::Pages));
    assert_eq!(units(&COUNTS_ROWS, reads), Some(Unit::Rows));

    let cpu = |total_ms: f64| {
        let scan = one(READ, |q| (q.total_time_ms, q.cpu_time_ms) = (total_ms, Some(5.0)));
        told(scan).metric_labels.iter().any(|label| label.starts_with("CPU share"))
    };
    assert_eq!([cpu(0.0), cpu(1.0)], [false, true]);
}

/// The rows a run changes come from the source's totals. Beside figures from Culprit's scans that is said.
#[test]
fn a_writes_rows_say_which_totals_they_come_from() {
    let said = |scan: ScanFixture| {
        decided(scan, None, |cx, case| {
            let window = cx.snapshot.workload.as_ref().unwrap().window_phrase();
            let cost = write_cost(cx, case.query, &case.proof);
            let (fewer, _) = heavy_remedy(cx, &case.proof, None, None, case.query, StatementKind::Write, true);
            let fix = fewer.fix(cx, case.query, &case.proof, None).summary;
            (cost.contains(&format!("on average over {window}")), fix.contains(&format!("nothing over {window}")))
        })
    };
    let few: fn(&mut QueryStat) = |q| {
        cheap(q);
        q.rows = Some(250.0);
    };
    assert_eq!(said(one(UPDATE, few)), (false, false));
    assert_eq!(said(scanned(UPDATE, 100.0, 10.0, 0.0, few)), (true, true));
    assert_eq!(said(scanned(UPDATE, 500.0, 10.0, 0.0, few)), (false, false), "half of all its runs");

    let rewrites = |text: &str| {
        decided(one(text, cheap), None, |cx, case| write_cost(cx, case.query, &case.proof)).contains("rewrites it")
    };
    let known =
        "INSERT INTO app.orders (id, note) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET id = orders.id RETURNING id";
    assert!(rewrites(known));
    assert!(!rewrites("INSERT INTO app.orders (id) VALUES ($1)"));
}

#[test]
fn a_share_is_of_the_time_the_source_could_attribute() {
    let summary =
        |untracked| told(one(READ, |_| {}).workload(|workload| workload.untracked_time_ms = untracked)).summary;
    assert!(summary(None).contains("of all database time"));
    assert!(summary(Some(1.0)).contains("could attribute"));
}

/// An average beside another list's finding follows the same rule as the metrics here.
#[test]
fn an_average_is_repeated_only_where_the_scans_differ() {
    let shown = |runs, mean_ms| {
        let fixture = scanned(READ, runs, mean_ms, 0.0, |_| {}).admit();
        let workload = fixture.base().fields().workload.as_ref().unwrap();
        average_metrics(Some(workload), &workload.queries[0]).len()
    };
    assert_eq!([shown(100.0, 10.0), shown(100.0, 20.0), shown(500.0, 20.0)], [1, 2, 1]);
}

#[test]
fn a_step_reads_a_table_by_its_kind_and_name() {
    let reads = |kind, object: Option<&str>, index: Option<&str>| {
        let mut node = step(kind, 1.0);
        (node.object, node.index) = (object.map(Into::into), index.map(Into::into));
        reads_table(&node)
    };
    assert!(reads(NodeKind::Scan, Some("app.orders"), None));
    assert!(reads(NodeKind::Seek, None, Some("orders_id")));
    assert!(!reads(NodeKind::Lookup, None, None));
    assert!(!reads(NodeKind::Sort, Some("app.orders"), Some("orders_id")));
}

/// Each step's advice is its own, and a step the plan doesn't have gets none.
#[test]
fn a_steps_advice_is_about_that_step() {
    let advice = |id: u32| {
        let scan = one("SELECT note FROM app.orders WHERE kind = 7 ORDER BY note", |q| {
            q.rows = Some(900.0 * q.executions);
            let filtered = plan(NodeKind::Scan, 500.0, |node| {
                (node.id, node.predicate) = (1, Some("kind = 7".into()));
                (node.est_rows, node.rows_read) = (900.0, Some(1_000.0));
            });
            q.plan = Some(under(filtered, NodeKind::Sort, |_| {}));
        });
        decided(scan, None, |cx, case| operator_fix(cx, &case.proof, case.query, id).map(|fix| fix.summary))
    };
    let (scan, sort) = (advice(1).unwrap(), advice(100).unwrap());
    assert!(scan.contains("orders") && !sort.contains("orders"), "{scan} | {sort}");
    assert_eq!(advice(7), None);
}

/// Only a scan with a filter can be narrowed.
#[test]
fn a_step_is_narrowed_only_where_it_filters_a_scan() {
    let narrowed = |kind, predicate: Option<&str>| {
        let predicate = predicate.map(str::to_owned);
        let scan = one(READ, |q| {
            q.rows = Some(900.0 * q.executions);
            q.plan = Some(plan(kind, 500.0, |node| {
                node.predicate = predicate;
                (node.est_rows, node.rows_read) = (900.0, Some(1_000.0));
            }));
        });
        decided(scan, None, |_, case| {
            let input = admitted_plan(case.query, &case.proof).unwrap();
            scan_step(&case.proof, input, &case.plan.unwrap().root, case.query, StatementKind::Read).is_some()
        })
    };
    assert!(narrowed(NodeKind::Scan, Some("kind = 7")));
    assert!(!narrowed(NodeKind::Scan, None));
    assert!(!narrowed(NodeKind::Seek, Some("kind = 7")));
}

/// Reads that return nothing are looked for at the first seek whose index, table and check the plan names.
#[test]
fn a_seek_is_measured_only_where_the_plan_names_it() {
    let measured = |first: fn(&mut PlanNode), lookup: bool| {
        let scan = one(READ, |q| {
            (q.logical_reads, q.rows) = (Some(500_000.0), Some(0.0));
            let mut found = plan(NodeKind::Seek, 1.0, |node| {
                node.names.index = Some(SqlIdent::new("orders_day").unwrap());
                node.seek_predicate = Some("day = 7".into());
                node.predicate = Some("state = 'open'".into());
            });
            let mut second = found.root.clone();
            second.id = 2;
            if lookup {
                (second.kind, second.seek_predicate, second.predicate) = (NodeKind::Lookup, None, None);
                second.names.index = None;
            }
            first(&mut found.root);
            q.plan = Some(under(found, NodeKind::Join, |join| join.children.push(second)));
        });
        decided(scan, None, |_, case| matches!(case.lead, Lead::Lookups(_)).then_some(case.plan_node).flatten())
    };
    assert_eq!(measured(|_| {}, false), Some(1));
    let unnamed: [fn(&mut PlanNode); 3] =
        [|node| node.names.index = None, |node| node.names.relation = None, |node| node.predicate = None];
    assert_eq!(unnamed.map(|change| measured(change, false)), [Some(2); 3]);
    assert_eq!(measured(|_| {}, true), Some(1), "the lookup checks nothing, the seek does");
    assert_eq!(measured(|node| node.predicate = Some("1 = 1".into()), false), None, "no column is checked");
}
