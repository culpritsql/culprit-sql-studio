#[cfg(test)]
mod tests {
    use culprit_core::{NodeKind, Plan, PlanKind, PlanNode, PlanWarning, engines::ids};
    use culprit_model::Properties;
    use culprit_plans::{
        CompareCatalog, CompareCatalogs, CompareContext, PlanDiff, ScenarioKind, plan_compare::CatalogStatistic,
    };

    fn compare_fixture(a: &Plan, a_name: &str, b: &Plan, b_name: &str, context: &CompareContext) -> PlanDiff {
        compare_with_database(a, a_name, b, b_name, context, "local_db")
    }

    fn compare_with_database(
        a: &Plan,
        a_name: &str,
        b: &Plan,
        b_name: &str,
        context: &CompareContext,
        database: &str,
    ) -> PlanDiff {
        let [a_catalog, b_catalog] = [a, b].map(|plan| {
            CompareCatalog::from_verified_catalog(
                plan.portable(),
                "fixture",
                context.taken_at.as_deref().unwrap_or_default(),
                "fixture-revision".into(),
                database,
                Some(database.into()),
                context.statistics.clone(),
            )
        });
        let catalogs = CompareCatalogs::new(Some(a_catalog), Some(b_catalog));
        crate::plan_io::compare((a, a_name), (b, b_name), catalogs, crate::fixture_admission::fixture_roster()).unwrap()
    }

    fn node(
        op: &str,
        kind: NodeKind,
        object: Option<&str>,
        index: Option<&str>,
        est: f64,
        children: Vec<PlanNode>,
    ) -> PlanNode {
        PlanNode {
            names: Default::default(),
            facts: Default::default(),
            id: 0,
            op: op.into(),
            kind,
            detail: None,
            object: object.map(str::to_string),
            index: index.map(str::to_string),
            seek_predicate: None,
            predicate: None,
            est_rows: est,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: 1.0 + children.iter().map(|c| c.subtree_cost).sum::<f64>(),
            self_cost: 0.0,
            act_time_ms: None,
            warnings: Vec::new(),
            props: Properties::new(),
            children,
            runtime: None,
        }
    }

    fn plan(mut root: PlanNode, facts: culprit_model::plan::PlanFacts) -> Plan {
        fn number(n: &mut PlanNode, next: &mut u32) {
            n.id = *next;
            *next += 1;
            n.children.iter_mut().for_each(|c| number(c, next));
        }
        number(&mut root, &mut 0);
        crate::plan_boundary::fixture::set_names(&mut root);
        let mut plan = Plan::new(culprit_core::PortablePlan {
            facts,
            view: None,
            engine: ids::MSSQL,
            kind: PlanKind::Estimated,
            statement: Some("SELECT * FROM orders WHERE status = @p1".into()),
            total_cost: root.subtree_cost,
            root,
            warnings: Vec::new(),
            index_hints: Vec::new(),
            props: Properties::new(),
            raw: None,
            insights: None,
        })
        .unwrap();
        plan.compute_self_costs();
        plan
    }

    #[test]
    fn scoped_statistics_do_not_cross_the_plans_database_qualifier() {
        let statistics = [CatalogStatistic {
            schema: "dbo".into(),
            table: "orders".into(),
            name: "orders_stats".into(),
            rows: Some(1000.0),
            modifications: Some(500.0),
            rows_sampled: None,
            last_updated: None,
            auto_created: false,
        }];
        let context = CompareContext { statistics: statistics.to_vec(), taken_at: None };
        let build = |name, estimate: f64| {
            let mut scan = node("Table Scan", NodeKind::Scan, Some(name), None, estimate, vec![]);
            scan.est_rows = estimate;
            plan(scan, Default::default())
        };
        let has_stale_detail = |name, database| {
            let before = build(name, 10.0);
            let after = build(name, 10_000.0);
            compare_with_database(&before, "Before", &after, "After", &context, database)
                .scenarios
                .iter()
                .filter_map(|scenario| scenario.detail.as_deref())
                .any(|detail| detail.contains("50% of the table changed"))
        };
        assert!(has_stale_detail("[local_db].[dbo].[orders]", "local_db"));
        assert!(!has_stale_detail("[other_db].[dbo].[orders]", "local_db"));
        assert!(has_stale_detail("[other_db].[dbo].[orders]", "other_db"));
    }

    #[test]
    fn database_names_are_ignored_when_lining_plans_up() {
        let a = plan(
            node("Index Seek", NodeKind::Seek, Some("shop_prod.dbo.orders"), Some("ix_status"), 12.0, vec![]),
            culprit_model::plan::PlanFacts::default(),
        );
        let b = plan(
            node("Index Seek", NodeKind::Seek, Some("shop_test.dbo.orders"), Some("ix_status"), 12.0, vec![]),
            culprit_model::plan::PlanFacts::default(),
        );
        let diff = compare_fixture(&a, "prod", &b, "test", &CompareContext::default());
        assert!(diff.same_shape, "{:#?}", diff.changes);
        assert_eq!(diff.regions.len(), 1);
    }

    #[test]
    fn stale_statistics_and_parameters_explain_different_estimates() {
        let a = plan(
            node("Index Seek", NodeKind::Seek, Some("dbo.orders"), Some("ix_status"), 12.0, vec![]),
            culprit_model::plan::PlanFacts {
                compiled_parameters: Some("@p1 = N'open'".into()),
                cardinality_estimator: Some(150),
                ..Default::default()
            },
        );
        let b = plan(
            node("Clustered Index Scan", NodeKind::Scan, Some("dbo.orders"), Some("pk_orders"), 140_000.0, vec![]),
            culprit_model::plan::PlanFacts {
                compiled_parameters: Some("@p1 = N'open'".into()),
                cardinality_estimator: Some(160),
                ..Default::default()
            },
        );
        let ctx = CompareContext {
            statistics: vec![CatalogStatistic {
                schema: "dbo".into(),
                table: "orders".into(),
                name: "ix_status".into(),
                last_updated: Some("2026-10-05T00:00:00Z".into()),
                rows: Some(1_000_000.0),
                rows_sampled: None,
                modifications: Some(230_000.0),
                auto_created: false,
            }],
            taken_at: Some("2026-10-11T00:00:00Z".into()),
        };
        let diff = compare_fixture(&a, "Plan 1", &b, "Plan 2", &ctx);
        let kinds: Vec<ScenarioKind> = diff.scenarios.iter().map(|s| s.kind).collect();
        assert!(kinds.contains(&ScenarioKind::Estimator), "{kinds:?}");
        assert!(!kinds.contains(&ScenarioKind::Parameters), "same parameters are not a scenario");
        let estimates =
            diff.scenarios.iter().find(|s| s.kind == ScenarioKind::Estimates).expect("an estimates scenario");
        assert_eq!(estimates.title, "On orders, Plan 1 expects 12 rows and Plan 2 expects 140K rows.");
        let detail = estimates.detail.as_deref().unwrap();
        assert!(
            detail.starts_with(
                "Statistics on orders are stale: 23% of the table changed since they were updated, 6.0 days before the \
                 scan."
            ),
            "{detail}"
        );
        assert!(
            diff.scenarios.iter().any(|s| s.kind == ScenarioKind::Index && s.title == "Different indexes on orders.")
        );
    }

    #[test]
    fn spill_comparison_reports_captured_warnings_without_proving_a_clean_execution_or_cause() {
        let mut actual =
            plan(node("Sort", NodeKind::Sort, None, None, 10_000.0, vec![]), culprit_model::plan::PlanFacts::default());
        crate::plan_boundary::fixture::edit(&mut actual, |actual| {
            actual.kind = PlanKind::Actual;
            actual.root.act_rows = Some(10_000.0);
            actual.root.warnings.push(PlanWarning::Spill);
        });
        let estimated =
            plan(node("Sort", NodeKind::Sort, None, None, 10_000.0, vec![]), culprit_model::plan::PlanFacts::default());
        let diff = compare_fixture(&actual, "Actual", &estimated, "Estimated", &CompareContext::default());
        let spill = diff.scenarios.iter().find(|scenario| scenario.kind == ScenarioKind::Memory).unwrap();
        assert!(spill.title.contains("records a spill warning"));
        let detail = spill.detail.as_deref().unwrap();
        assert!(detail.contains("does not establish a spill-free execution"));
        assert!(detail.contains("elapsed cost or cause"));
        assert!(!detail.contains("underestimated"));
    }

    #[test]
    fn different_parameter_values_are_named() {
        let a = plan(
            node("Index Seek", NodeKind::Seek, Some("dbo.orders"), Some("ix_status"), 12.0, vec![]),
            culprit_model::plan::PlanFacts { compiled_parameters: Some("@p1 = N'rare'".into()), ..Default::default() },
        );
        let b = plan(
            node("Clustered Index Scan", NodeKind::Scan, Some("dbo.orders"), Some("pk_orders"), 140_000.0, vec![]),
            culprit_model::plan::PlanFacts {
                compiled_parameters: Some("@p1 = N'common'".into()),
                ..Default::default()
            },
        );
        let diff = compare_fixture(&a, "plan A", &b, "plan B", &CompareContext::default());
        let p = diff.scenarios.iter().find(|s| s.kind == ScenarioKind::Parameters).expect("parameters");
        assert_eq!(
            p.title,
            "Compiled for different parameter values: plan A for @p1 = N'rare'; plan B for @p1 = N'common'."
        );
        let e = diff.scenarios.iter().find(|s| s.kind == ScenarioKind::Estimates).unwrap();
        assert!(e.detail.as_deref().unwrap().contains("parameter values"));
    }

    // Every scenario, word for word, as two plans and what Culprit knows about their tables raise it: the messages come
    // from locales/en.json.
    #[test]
    fn scenarios_say_why_plans_differ_in_english() {
        let seek = || node("Index Seek", NodeKind::Seek, Some("dbo.orders"), Some("ix_status"), 12.0, vec![]);
        let scan =
            || node("Clustered Index Scan", NodeKind::Scan, Some("dbo.orders"), Some("pk_orders"), 140_000.0, vec![]);
        let facts = culprit_model::plan::PlanFacts::default;
        let stats = |taken_at: Option<&str>| CompareContext {
            statistics: vec![CatalogStatistic {
                schema: "dbo".into(),
                table: "orders".into(),
                name: "ix_status".into(),
                last_updated: Some("2026-10-05T00:00:00Z".into()),
                rows: Some(1_000_000.0),
                rows_sampled: None,
                modifications: Some(230_000.0),
                auto_created: false,
            }],
            taken_at: taken_at.map(str::to_string),
        };
        let kind = |mut p: Plan, kind: PlanKind| {
            crate::plan_boundary::fixture::edit(&mut p, |p| p.kind = kind);
            p
        };
        let mut other_statement = plan(seek(), facts());
        crate::plan_boundary::fixture::edit(&mut other_statement, |other_statement| {
            other_statement.statement = Some("SELECT * FROM orders WHERE region = @p1".into())
        });
        let mut converts = plan(seek(), facts());
        crate::plan_boundary::fixture::edit(&mut converts, |converts| {
            {
                converts.root.warnings = vec![PlanWarning::ImplicitConversion]
            };
            {
                converts.root.predicate = Some("CONVERT_IMPLICIT(nvarchar(64),[dbo].[orders].[status],0)=[@p1]".into())
            };
        });
        let parallel = |dop: Option<u32>, blocker: Option<&str>| {
            let mut p = plan(seek(), culprit_model::plan::PlanFacts { degree_of_parallelism: dop, ..facts() });
            p.facts_mut().parallelism_blocker = blocker.map(str::to_string);
            p
        };
        let gathered = plan(node("Parallelism", NodeKind::Parallelism, None, None, 12.0, vec![seek()]), facts());
        let granted = |kb: f64| plan(seek(), culprit_model::plan::PlanFacts { memory_granted_kb: Some(kb), ..facts() });
        let misestimated = |rows: f64| {
            let mut root = seek();
            root.act_rows = Some(rows);
            root.act_executions = Some(1.0);
            kind(plan(root, facts()), PlanKind::Actual)
        };
        let ctx = CompareContext::default();
        let cases: Vec<(&str, Plan, Plan, CompareContext)> = vec![
            ("statements", plan(seek(), facts()), other_statement, ctx.clone()),
            ("actual and estimated", kind(plan(seek(), facts()), PlanKind::Actual), plan(seek(), facts()), ctx.clone()),
            ("estimated and actual", plan(seek(), facts()), kind(plan(seek(), facts()), PlanKind::Actual), ctx.clone()),
            (
                "estimated and generic",
                plan(seek(), facts()),
                kind(plan(seek(), facts()), PlanKind::Generic),
                ctx.clone(),
            ),
            (
                "estimator and parameters",
                plan(
                    seek(),
                    culprit_model::plan::PlanFacts {
                        cardinality_estimator: Some(70),
                        compiled_parameters: Some("@p1 = N'rare'".into()),
                        ..facts()
                    },
                ),
                plan(
                    scan(),
                    culprit_model::plan::PlanFacts {
                        cardinality_estimator: Some(160),
                        compiled_parameters: Some("@p1 = N'common'".into()),
                        ..facts()
                    },
                ),
                ctx.clone(),
            ),
            ("stale", plan(seek(), facts()), plan(scan(), facts()), stats(Some("2026-10-11T00:00:00Z"))),
            ("stale, no age", plan(seek(), facts()), plan(scan(), facts()), stats(None)),
            ("estimates", plan(seek(), facts()), plan(scan(), facts()), ctx.clone()),
            ("misestimate", misestimated(40_000.0), misestimated(12.0), ctx.clone()),
            ("misestimate, stale", misestimated(12.0), misestimated(40_000.0), stats(Some("2026-10-11T00:00:00Z"))),
            ("converts", plan(seek(), facts()), converts.clone(), ctx.clone()),
            ("converts no more", converts, plan(seek(), facts()), ctx.clone()),
            (
                "parallel",
                parallel(Some(8), None),
                parallel(Some(1), Some("CouldNotGenerateValidParallelPlan")),
                ctx.clone(),
            ),
            ("serial", parallel(None, None), gathered, ctx.clone()),
            ("memory", granted(40_000.0), granted(1_024.0), ctx.clone()),
            ("memory, less", granted(1_024.0), granted(40_000.0), ctx.clone()),
        ];
        let mut out = Vec::new();
        for (name, a, b, ctx) in cases {
            out.push(format!("## {name}"));
            for s in compare_fixture(&a, "plan A", &b, "Plan 2", &ctx).scenarios {
                out.push(format!("{:?}: {} | {}", s.kind, s.title, s.detail.as_deref().unwrap_or("-")));
            }
        }
        let got = out.join("\n");
        assert_eq!(
            got,
            r#"## statements
Statement: These plans are for different statements. | Some differences may come from the SQL itself (another filter, join or column), not from the optimizer.
## actual and estimated
PlanKind: plan A is an actual plan and Plan 2 isn't. | Compare estimates with estimates; actual rows and times only exist on the executed plan.
## estimated and actual
PlanKind: Plan 2 is an actual plan and plan A isn't. | Compare estimates with estimates; actual rows and times only exist on the executed plan.
## estimated and generic
PlanKind: plan A is a estimated plan and Plan 2 a generic plan. | Compare estimates with estimates; actual rows and times only exist on the executed plan.
## estimator and parameters
Estimator: Different cardinality estimators: version 70 in plan A, 160 in Plan 2. | SQL Server estimates rows differently per estimator version. It follows the database's compatibility level unless a hint or LEGACY_CARDINALITY_ESTIMATION overrides it, so a compatibility-level change alone can change the plan.
Parameters: Compiled for different parameter values: plan A for @p1 = N'rare'; Plan 2 for @p1 = N'common'. | A plan is optimized for the values it was first compiled with. When some values match a few rows and others many, the same query gets very different plans (parameter sensitivity).
Estimates: On orders, plan A expects 12 rows and Plan 2 expects 140K rows. | The parameter values they were compiled for likely match very different numbers of rows.
Index: Different indexes on orders. | orders: plan A uses ix_status, Plan 2 uses pk_orders. If an index was added, dropped or rebuilt between the two plans, that explains it; otherwise the optimizer chose differently because it expected a different number of rows.
## stale
Estimates: On orders, plan A expects 12 rows and Plan 2 expects 140K rows. | Statistics on orders are stale: 23% of the table changed since they were updated, 6.0 days before the scan. The two plans may have been compiled before and after an update.
Index: Different indexes on orders. | orders: plan A uses ix_status, Plan 2 uses pk_orders. If an index was added, dropped or rebuilt between the two plans, that explains it; otherwise the optimizer chose differently because it expected a different number of rows.
## stale, no age
Estimates: On orders, plan A expects 12 rows and Plan 2 expects 140K rows. | Statistics on orders are stale: 23% of the table changed since they were updated. The two plans may have been compiled before and after an update.
Index: Different indexes on orders. | orders: plan A uses ix_status, Plan 2 uses pk_orders. If an index was added, dropped or rebuilt between the two plans, that explains it; otherwise the optimizer chose differently because it expected a different number of rows.
## estimates
Estimates: On orders, plan A expects 12 rows and Plan 2 expects 140K rows. | Different row estimates lead the optimizer to different joins and access paths. They come from different parameter values, newer statistics or a different estimator.
Index: Different indexes on orders. | orders: plan A uses ix_status, Plan 2 uses pk_orders. If an index was added, dropped or rebuilt between the two plans, that explains it; otherwise the optimizer chose differently because it expected a different number of rows.
## misestimate
Estimates: plan A: estimated 12 rows from orders, got 40K. | Estimates this far off lead to the wrong join type, too little memory or a needless scan.
## misestimate, stale
Estimates: Plan 2: estimated 12 rows from orders, got 40K. | Statistics on orders are stale: 23% of the table changed since they were updated, 6.0 days before the scan.
## converts
Conversion: Plan 2 converts a column's type before comparing it; plan A doesn't. | A converted column can't be searched through its index, so the plan reads every entry instead. Here: CONVERT_IMPLICIT(nvarchar(64),status,0) = @p1. This usually means the application sent the parameter with a different type (e.g. nvarchar for a varchar column).
## converts no more
Conversion: plan A converts a column's type before comparing it; Plan 2 doesn't. | A converted column can't be searched through its index, so the plan reads every entry instead. Here: CONVERT_IMPLICIT(nvarchar(64),status,0) = @p1. This usually means the application sent the parameter with a different type (e.g. nvarchar for a varchar column).
## parallel
Parallelism: plan A runs in parallel (8 threads); Plan 2 runs on one thread. | Plan 2 couldn't go parallel: could not generate valid parallel plan.
## serial
Parallelism: Plan 2 runs in parallel; plan A runs on one thread. | Parallelism helps large scans and joins and costs more CPU; the optimizer only chooses it when the estimated cost passes the server's threshold.
## memory
Memory: plan A reserves 39.1 MB of memory per run; Plan 2 1.0 MB. | Sorts and hashes get memory sized from the row estimates. A large grant on a busy server makes other queries wait for memory; a small one spills to tempdb.
## memory, less
Memory: Plan 2 reserves 39.1 MB of memory per run; plan A 1.0 MB. | Sorts and hashes get memory sized from the row estimates. A large grant on a busy server makes other queries wait for memory; a small one spills to tempdb."#
        );
    }

    fn estimate_titles(a: &Plan, b: &Plan) -> Vec<String> {
        let diff = compare_fixture(a, "plan A", b, "plan B", &CompareContext::default());
        diff.scenarios.into_iter().filter(|s| s.kind == ScenarioKind::Estimates).map(|s| s.title).collect()
    }

    #[test]
    fn inner_sides_compare_their_estimate_per_execution() {
        // Plan A expects one order and plan B 140K; each seeks one customer per order. The customers seek expects one
        // row per execution in both: only how often it runs differs, and the orders estimates say that.
        let join = |orders: f64, per_order: f64| {
            let mut customers =
                node("Clustered Index Seek", NodeKind::Seek, Some("dbo.customers"), Some("pk"), per_order, vec![]);
            customers.est_executions = orders;
            let outer = node("Index Seek", NodeKind::Seek, Some("dbo.orders"), Some("ix_status"), orders, vec![]);
            plan(
                node("Nested Loops", NodeKind::Join, None, None, orders * per_order, vec![outer, customers]),
                culprit_model::plan::PlanFacts::default(),
            )
        };
        assert_eq!(
            estimate_titles(&join(1.0, 1.0), &join(140_000.0, 1.0)),
            vec!["On orders, plan A expects 1 row and plan B expects 140K rows."]
        );
        // Another estimate per execution is a difference in the customers estimate itself.
        let titles = estimate_titles(&join(100.0, 1.0), &join(100.0, 1_000.0));
        assert_eq!(titles.len(), 1, "{titles:?}");
        assert!(titles[0].starts_with("On customers, plan A expects 1 row and plan B expects"), "{titles:?}");
        assert!(titles[0].ends_with(" per execution."), "{titles:?}");
    }

    #[test]
    fn actual_rows_are_held_to_the_estimate_for_the_runs_that_happened() {
        let ran = |mut n: PlanNode, rows: f64, runs: f64| {
            n.act_rows = Some(rows);
            n.act_executions = Some(runs);
            n
        };
        let actual = |root: PlanNode| {
            let mut p = plan(root, culprit_model::plan::PlanFacts::default());
            crate::plan_boundary::fixture::edit(&mut p, |p| p.kind = PlanKind::Actual);
            p
        };
        // SQL Server: the orders seek expected 100 rows and got 10K, so the customers seek ran 10K times where 100 were
        // planned, and found the one row per run it expected. Only orders is misestimated.
        let mut customers =
            node("Clustered Index Seek", NodeKind::Seek, Some("dbo.customers"), Some("pk_customers"), 1.0, vec![]);
        customers.est_executions = 100.0;
        let orders = node("Index Seek", NodeKind::Seek, Some("dbo.orders"), Some("ix_status"), 100.0, vec![]);
        let join = node(
            "Nested Loops",
            NodeKind::Join,
            None,
            None,
            100.0,
            vec![ran(orders, 10_000.0, 1.0), ran(customers, 10_000.0, 10_000.0)],
        );
        let nested = actual(ran(join, 10_000.0, 1.0));
        let titles = estimate_titles(&nested, &nested);
        assert!(!titles.is_empty() && titles.iter().all(|t| t.contains("from orders")), "{titles:?}");

        // PostgreSQL: a scan's estimate is for a full run, and the Limit above stopped it after 10 rows.
        let scan = node("Seq Scan", NodeKind::Scan, Some("public.orders"), None, 5_000_000.0, vec![]);
        let limited =
            actual(ran(node("Limit", NodeKind::Other, None, None, 10.0, vec![ran(scan, 10.0, 1.0)]), 10.0, 1.0));
        assert_eq!(estimate_titles(&limited, &limited), Vec::<String>::new());
    }
}
