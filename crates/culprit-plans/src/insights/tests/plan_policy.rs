use super::*;
use culprit_core::Roster;

fn with_inputs(plan: &Plan, check: impl Fn(PlanInput<'_>)) {
    let roster = Roster::new([plan.engine]).unwrap();
    check(PlanInput::Saved(plan));
    check(PlanInput::Resolved(PlanView::resolve(plan, &roster).unwrap()));
}

#[test]
fn plan_policy_catalog_inference_matrix() {
    for engine in Engine::ALL {
        for (qualifiers, whole_read) in [
            (&["sys.objects"][..], engine != Engine::Mssql),
            (&["sys.objects", "app.orders"][..], true),
            (&["app.orders"][..], true),
            (&[][..], true),
        ] {
            let mut root = filtered_scan(0, "Table Scan", "orders", "state = 1");
            root.children = qualifiers
                .iter()
                .enumerate()
                .map(|(i, object)| {
                    let mut child = node(i as u32 + 1, "Table Scan", NodeKind::Scan);
                    child.object = Some((*object).into());
                    child
                })
                .collect();
            let plan = plan(engine, root);
            with_inputs(&plan, |input| {
                assert_eq!(whole_read_matters_in(input, &plan.root), whole_read, "{engine} {qualifiers:?}");
            });
        }
    }
}

#[test]
fn plan_policy_date_cast_matrix() {
    for engine in Engine::ALL {
        for (filter, wrapped) in [
            ("CAST(placed_at AS date) = '2024-01-01'", engine != Engine::Mssql),
            ("CONVERT(date, placed_at) = '2024-01-01'", engine != Engine::Mssql),
            ("CAST(placed_at AS datetime) = '2024-01-01'", true),
            ("CONVERT(datetime, placed_at) = '2024-01-01'", true),
            ("placed_at = CONVERT(date, ?)", false),
            ("placed_at = CONVERT(datetime, '2024-01-01')", false),
            ("placed_at = CAST(? AS date)", false),
            ("(placed_at)::date = '2024-01-01'", true),
            ("placed_at = '2024-01-01'", false),
        ] {
            let mut scan = filtered_scan(0, "Table Scan", "app.orders", filter);
            scan.est_rows = 10_000.0;
            let plan = actual(engine, scan, 900.0);
            with_inputs(&plan, |input| {
                let items = insights_in(input);
                assert_eq!(items.iter().any(|item| item.rule == "non-sargable"), wrapped, "{engine} {filter}");
                let estimate = items.iter().find(|item| item.rule == "misestimate").unwrap();
                assert_eq!(
                    estimate.detail.contains(&t!("insight.misestimate.detail.expression")),
                    wrapped,
                    "{engine} {filter}"
                );
            });
        }
    }
}

#[test]
fn plan_policy_unknown_date_cast_withholds_cast_dependent_advice() {
    struct TestPlanProfile {
        date_cast_index_use: DateCastIndexUse,
    }
    const PROFILE: TestPlanProfile = TestPlanProfile { date_cast_index_use: DateCastIndexUse::Unknown };

    let inspect = |filter: &str| {
        let mut scan = filtered_scan(0, "Table Scan", "app.orders", filter);
        scan.est_rows = 10_000.0;
        actual(Engine::Mssql, scan, 900.0)
    };
    for filter in [
        "CAST(placed_at AS date) = '2024-01-01'",
        "CONVERT(date, placed_at) = '2024-01-01'",
        "(placed_at)::date = '2024-01-01'",
    ] {
        let plan = inspect(filter);
        let mut cx = Cx::new(&plan);
        cx.date_cast_index_use = PROFILE.date_cast_index_use;
        assert!(non_sargable(&cx).is_empty(), "{filter}");
        assert!(scan_filter(&cx).is_empty(), "{filter}");
        let drafts = misestimate(&cx);
        let [estimate] = drafts.as_slice() else { panic!("expected an independent row misestimate for {filter}") };
        assert!(!estimate.detail.contains(&t!("insight.misestimate.detail.expression")), "{filter}");
        assert_eq!(estimate.fix, t!("insight.misestimate.fix.below"), "{filter}");
        assert_eq!(estimate.fix_sql, None, "{filter}");
    }
    let plan = inspect("CAST(placed_at AS date) = '2024-01-01' AND LOWER(status) = 'open'");
    let mut cx = Cx::new(&plan);
    cx.date_cast_index_use = PROFILE.date_cast_index_use;
    assert_eq!(non_sargable(&cx).len(), 1, "an independently established wrapper still matters");
    assert!(misestimate(&cx)[0].detail.contains(&t!("insight.misestimate.detail.expression")));
}

#[test]
fn plan_policy_parallel_worker_matrix() {
    for engine in Engine::ALL {
        let mut step = node(0, "Parallel Scan", NodeKind::Parallelism);
        step.act_rows = Some(100_000.0);
        let mut plan = actual(engine, step, 1000.0);
        with_inputs(&plan, |input| {
            assert!(!insights_in(input).iter().any(|item| item.rule == "parallel-skew"), "{engine}");
        });
        plan.root.runtime =
            Some(culprit_core::NodeRuntime { thread_rows: vec![98_000.0, 1000.0, 1000.0, 0.0], ..Default::default() });
        with_inputs(&plan, |input| {
            let items = insights_in(input);
            let skew = items.iter().find(|item| item.rule == "parallel-skew");
            let (unit, workers) = match engine {
                Engine::Mssql => ("thread", 4),
                Engine::Postgres => ("process", 5),
                _ => {
                    assert!(skew.is_none(), "{engine}");
                    return;
                }
            };
            let skew = skew.unwrap();
            assert_eq!(skew.title, format!("One {unit} of {workers} handled 98% of the rows in Parallel Scan"));
            assert_eq!(
                skew.detail,
                format!("Parallel work is only as fast as its busiest {unit}; the others finished early and waited.")
            );
            assert_eq!(skew.fix, t!("insight.parallel_skew.fix"));
            assert_eq!(skew.verify, format!("Run with actual rows: each {unit} handles a similar share."));
        });
    }
}
