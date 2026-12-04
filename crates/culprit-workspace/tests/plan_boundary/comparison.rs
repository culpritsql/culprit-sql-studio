#[cfg(test)]
pub(crate) fn fixture_diff(a: &Plan, b: &Plan) -> PlanDiff {
    let roster = culprit_portable_roster::builtin_roster();
    let [a, b] = [a, b].map(|plan| PlanView::resolve(plan, &roster).unwrap());
    compare(
        a.wire(),
        &PlanName { inline: &t!("core.plan_diff.name.plan_a"), initial: &t!("core.plan_diff.name.plan_a_initial") },
        b.wire(),
        &PlanName { inline: &t!("core.plan_diff.name.plan_b"), initial: &t!("core.plan_diff.name.plan_b_initial") },
        crate::plan_compare::ScenarioCatalogs::default(),
        [a.policy(), b.policy()],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::PlanKind;
    use culprit_model::{EngineId, Properties};

    fn node(
        op: &str,
        kind: NodeKind,
        object: Option<&str>,
        index: Option<&str>,
        cost: f64,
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
            est_rows: 10.0,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: cost + children.iter().map(|c| c.subtree_cost).sum::<f64>(),
            self_cost: 0.0,
            act_time_ms: None,
            runtime: None,
            warnings: Vec::new(),
            props: Properties::new(),
            children,
        }
    }

    fn plan(engine: EngineId, mut root: PlanNode) -> Plan {
        fn number(n: &mut PlanNode, next: &mut u32) {
            n.id = *next;
            *next += 1;
            n.children.iter_mut().for_each(|c| number(c, next));
        }
        number(&mut root, &mut 0);
        crate::plan_fixture::set_names(&mut root);
        let mut plan = culprit_model::Plan::new(culprit_model::PortablePlan {
            facts: Default::default(),
            view: None,
            engine,
            kind: PlanKind::Estimated,
            statement: None,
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

    fn seek_plan() -> Plan {
        plan(
            ids::MSSQL,
            node(
                "Nested Loops",
                NodeKind::Join,
                None,
                None,
                0.1,
                vec![
                    node("Index Seek", NodeKind::Seek, Some("shop.orders"), Some("ix_orders_customer"), 0.2, vec![]),
                    node("Key Lookup", NodeKind::Lookup, Some("shop.orders"), Some("pk_orders"), 0.3, vec![]),
                ],
            ),
        )
    }

    /// Everything a comparison says: its headlines, each change and each scenario.
    fn said(diff: &PlanDiff) -> String {
        let mut out = diff.headlines.clone();
        for c in &diff.changes {
            out.push(format!("  {:?}: {} | {}", c.kind, c.title, c.detail.as_deref().unwrap_or("-")));
        }
        for s in &diff.scenarios {
            out.push(format!("  ? {:?}: {} | {}", s.kind, s.title, s.detail.as_deref().unwrap_or("-")));
        }
        out.join("\n")
    }

    /// `plan` with actual times on its root and every step, as an executed plan carries them.
    fn timed(mut p: Plan, ms: f64) -> Plan {
        fn visit(n: &mut PlanNode, ms: f64) {
            n.act_time_ms = Some(ms);
            n.act_rows = Some(n.est_rows);
            n.act_executions = Some(1.0);
            n.children.iter_mut().for_each(|c| visit(c, ms / 2.0));
        }
        crate::plan_fixture::edit(&mut p, |fixture| visit(&mut fixture.root, ms));
        crate::plan_fixture::edit(&mut p, |p| p.kind = PlanKind::Actual);
        p
    }

    // What a comparison of two plans says, word for word, for every kind of headline and change: from locales/en.json.
    #[test]
    fn comparisons_say_what_changed_in_english() {
        let mut out = Vec::new();
        let scan = || {
            plan(
                ids::MSSQL,
                node("Clustered Index Scan", NodeKind::Scan, Some("shop.orders"), Some("pk_orders"), 4.0, vec![]),
            )
        };
        let hash = || {
            plan(
                ids::MSSQL,
                node(
                    "Hash Match",
                    NodeKind::Join,
                    None,
                    None,
                    2.0,
                    vec![
                        node(
                            "Index Seek",
                            NodeKind::Seek,
                            Some("shop.orders"),
                            Some("ix_orders_customer"),
                            0.2,
                            vec![],
                        ),
                        node("Key Lookup", NodeKind::Lookup, Some("shop.orders"), Some("pk_orders"), 0.3, vec![]),
                    ],
                ),
            )
        };
        let sorted = plan(
            ids::MSSQL,
            node(
                "Sort",
                NodeKind::Sort,
                None,
                None,
                2.0,
                vec![node("Compute Scalar", NodeKind::Compute, None, None, 0.5, vec![seek_plan().root])],
            ),
        );
        let spooled = plan(
            ids::MSSQL,
            node(
                "Index Spool",
                NodeKind::Other,
                None,
                None,
                2.0,
                vec![node(
                    "Eager Spool",
                    NodeKind::Other,
                    None,
                    None,
                    1.0,
                    vec![node(
                        "Filter",
                        NodeKind::Other,
                        None,
                        None,
                        1.0,
                        vec![node("Top", NodeKind::Other, None, None, 1.0, vec![seek_plan().root])],
                    )],
                )],
            ),
        );
        let mut warned = seek_plan();
        crate::plan_fixture::edit(&mut warned, |warned| {
            {
                warned.root.children[0].warnings = vec![PlanWarning::ImplicitConversion, PlanWarning::Spill]
            };
            warned.warnings = vec![PlanWarning::NoJoinPredicate];
        });
        let mut one_warning = seek_plan();
        crate::plan_fixture::edit(&mut one_warning, |one_warning| {
            one_warning.warnings = vec![PlanWarning::MissingStatistics]
        });
        let mut rows = seek_plan();
        crate::plan_fixture::edit(&mut rows, |rows| rows.root.children[0].est_rows = 5_000.0);
        let mut acted = timed(seek_plan(), 40.0);
        crate::plan_fixture::edit(&mut acted, |acted| acted.root.children[0].act_rows = Some(4_000.0));
        let mut cheap = seek_plan();
        crate::plan_fixture::edit(&mut cheap, |cheap| {
            cheap.root.children[1].self_cost = 0.0;
            cheap.root.children[0].op = "Index Seek (minor)".into();
        });
        let pg = plan(ids::POSTGRES, node("Seq Scan", NodeKind::Scan, Some("public.orders"), None, 50.0, vec![]));
        let sort = |engine: EngineId, op: &str, scan: &str| {
            plan(
                engine,
                node(
                    op,
                    NodeKind::Sort,
                    None,
                    None,
                    2.0,
                    vec![node(scan, NodeKind::Scan, Some("dbo.orders"), None, 5.0, vec![])],
                ),
            )
        };
        for (name, a, b) in [
            ("added, timed", timed(seek_plan(), 10.0), timed(sorted.clone(), 400.0)),
            ("removed, timed", timed(sorted.clone(), 400.0), timed(seek_plan(), 10.0)),
            ("operators", sort(ids::MSSQL, "Sort", "Table Scan"), sort(ids::POSTGRES, "Incremental Sort", "Seq Scan")),
            ("same", seek_plan(), seek_plan()),
            ("seek to scan", seek_plan(), scan()),
            ("scan to seek", scan(), seek_plan()),
            ("seek to scan, timed", timed(seek_plan(), 10.0), timed(scan(), 400.0)),
            ("scan to seek, timed", timed(scan(), 400.0), timed(seek_plan(), 10.0)),
            ("join", seek_plan(), hash()),
            ("join, timed", timed(seek_plan(), 10.0), timed(hash(), 30.0)),
            ("added", seek_plan(), sorted.clone()),
            ("removed", sorted.clone(), seek_plan()),
            ("added, many", seek_plan(), spooled.clone()),
            ("removed, many", spooled, seek_plan()),
            ("warnings", seek_plan(), warned.clone()),
            ("warnings gone", warned, seek_plan()),
            ("one warning", seek_plan(), one_warning),
            ("rows", seek_plan(), rows),
            ("actual rows", timed(seek_plan(), 40.0), acted),
            ("minor", seek_plan(), cheap),
            ("engines", seek_plan(), pg),
        ] {
            out.push(format!("## {name}\n{}", said(&fixture_diff(&a, &b))));
        }
        let named = crate::fixture_diff_named(&seek_plan(), "staging", &scan(), "query 7");
        out.push(format!("## named\n{}", said(&named)));
        let verified =
            verify_hypothetical_index_in(scan(), seek_plan(), &culprit_portable_roster::builtin_roster()).unwrap();
        out.push(format!("## hypothetical\n{}", said(&verified.diff)));
        // A different shape whose every change is too small to tell.
        let (a, b) = (seek_plan(), seek_plan());
        let mut minor = fixture_diff(&a, &b);
        minor.same_shape = false;
        let (fa, fb) = (Flat::new(&a), Flat::new(&b));
        out.push(format!(
            "## minor steps\n{}",
            headlines(
                &minor,
                &a,
                &b,
                &fa,
                &fb,
                [&PlanName::supplied("plan A"), &PlanName::supplied("Plan B")],
                [crate::fixture_plan(&a).policy(), crate::fixture_plan(&b).policy()]
            )
            .join("\n")
        ));
        // How each kind of step reads its table.
        for (op, kind, index) in [
            ("Index Seek", NodeKind::Seek, None),
            ("Key Lookup", NodeKind::Lookup, Some("pk")),
            ("Bitmap Heap Scan", NodeKind::Other, None),
        ] {
            out.push(verb(&node(op, kind, Some("dbo.orders"), index, 1.0, vec![]), &[]));
        }
        let got = out.join("\n");
        assert_eq!(
            got,
            r#"## added, timed
Plan B took 40× longer than plan A (10 ms → 400 ms).
Plan B adds a Sort and Compute Scalar (81% of its cost).
  Added: Only in B: Sort and Compute Scalar | 81% of that plan's cost
  Cost: Nested Loops: 10 ms → 100 ms | Actual time, across all executions
  Cost: Key Lookup on orders: 50% → 10% of the plan's cost | -
  Cost: Index Seek on orders: 5 ms → 50 ms | Actual time, across all executions
  Cost: Key Lookup on orders: 5 ms → 50 ms | Actual time, across all executions
  Cost: Index Seek on orders: 33% → 6% of the plan's cost | -
  Cost: Nested Loops: 17% → 3% of the plan's cost | -
## removed, timed
Plan B took 40× less time than plan A (400 ms → 10 ms).
Plan B has no Sort and Compute Scalar (plan A has).
  Removed: Only in A: Sort and Compute Scalar | 81% of that plan's cost
  Cost: Nested Loops: 100 ms → 10 ms | Actual time, across all executions
  Cost: Key Lookup on orders: 10% → 50% of the plan's cost | -
  Cost: Index Seek on orders: 50 ms → 5 ms | Actual time, across all executions
  Cost: Key Lookup on orders: 50 ms → 5 ms | Actual time, across all executions
  Cost: Index Seek on orders: 6% → 33% of the plan's cost | -
  Cost: Nested Loops: 3% → 17% of the plan's cost | -
## operators
These plans come from different engines (SQL Server and PostgreSQL), so their costs aren't comparable.
Plan B scans orders where plan A scans orders.
Plan B uses Incremental Sort where plan A uses Sort.
  Access: orders: Table Scan → Seq Scan | -
  Operator: Sort → Incremental Sort | -
## same
Plan B runs the same steps as plan A.
## seek to scan
Plan B is estimated 6.7× more expensive because it scans orders (100% of its cost) where plan A seeks ix_orders_customer and looks up the rows in orders.
  Access: orders: Key Lookup (pk_orders) → Clustered Index Scan (pk_orders) | 50% of the plan's cost in A, 100% in B
  Removed: Only in A: Nested Loops and Index Seek on orders | 50% of that plan's cost
  ? Index: Different indexes on orders. | orders: plan A uses ix_orders_customer and pk_orders, plan B uses pk_orders. If an index was added, dropped or rebuilt between the two plans, that explains it; otherwise the optimizer chose differently because it expected a different number of rows.
## scan to seek
Plan B is estimated 6.7× cheaper because it seeks ix_orders_customer and looks up the rows in orders where plan A scans orders (100% of plan A's cost).
  Access: orders: Clustered Index Scan (pk_orders) → Key Lookup (pk_orders) | 100% of the plan's cost in A, 50% in B
  Added: Only in B: Nested Loops and Index Seek on orders | 50% of that plan's cost
  ? Index: Different indexes on orders. | orders: plan A uses pk_orders, plan B uses ix_orders_customer and pk_orders. If an index was added, dropped or rebuilt between the two plans, that explains it; otherwise the optimizer chose differently because it expected a different number of rows.
## seek to scan, timed
Plan B took 40× longer because it scans orders (100% of its cost) where plan A seeks ix_orders_customer and looks up the rows in orders.
  Access: orders: Key Lookup (pk_orders) → Clustered Index Scan (pk_orders) | 50% of the plan's cost in A, 100% in B
  Removed: Only in A: Nested Loops and Index Seek on orders | 50% of that plan's cost
  ? Index: Different indexes on orders. | orders: plan A uses ix_orders_customer and pk_orders, plan B uses pk_orders. If an index was added, dropped or rebuilt between the two plans, that explains it; otherwise the optimizer chose differently because it expected a different number of rows.
## scan to seek, timed
Plan B took 40× less time because it seeks ix_orders_customer and looks up the rows in orders where plan A scans orders (100% of plan A's cost).
  Access: orders: Clustered Index Scan (pk_orders) → Key Lookup (pk_orders) | 100% of the plan's cost in A, 50% in B
  Added: Only in B: Nested Loops and Index Seek on orders | 50% of that plan's cost
  ? Index: Different indexes on orders. | orders: plan A uses pk_orders, plan B uses ix_orders_customer and pk_orders. If an index was added, dropped or rebuilt between the two plans, that explains it; otherwise the optimizer chose differently because it expected a different number of rows.
## join
Plan B is estimated 4.2× more expensive because it uses Hash Match where plan A uses Nested Loops.
  Operator: Nested Loops → Hash Match | 17% of the plan's cost in A, 80% in B
  Cost: Key Lookup on orders: 50% → 12% of the plan's cost | -
  Cost: Index Seek on orders: 33% → 8% of the plan's cost | -
## join, timed
Plan B took 3.0× longer because it uses Hash Match where plan A uses Nested Loops.
  Operator: Nested Loops → Hash Match | 17% of the plan's cost in A, 80% in B
  Cost: Key Lookup on orders: 50% → 12% of the plan's cost | -
  Cost: Index Seek on orders: 33% → 8% of the plan's cost | -
  Cost: Index Seek on orders: 5 ms → 15 ms | Actual time, across all executions
  Cost: Key Lookup on orders: 5 ms → 15 ms | Actual time, across all executions
## added
Plan B is estimated 5.2× more expensive than plan A (cost 0.600 → 3.100).
Plan B adds a Sort and Compute Scalar (81% of its cost).
  Added: Only in B: Sort and Compute Scalar | 81% of that plan's cost
  Cost: Key Lookup on orders: 50% → 10% of the plan's cost | -
  Cost: Index Seek on orders: 33% → 6% of the plan's cost | -
  Cost: Nested Loops: 17% → 3% of the plan's cost | -
## removed
Plan B is estimated 5.2× cheaper than plan A (cost 3.100 → 0.600).
Plan B has no Sort and Compute Scalar (plan A has).
  Removed: Only in A: Sort and Compute Scalar | 81% of that plan's cost
  Cost: Key Lookup on orders: 10% → 50% of the plan's cost | -
  Cost: Index Seek on orders: 6% → 33% of the plan's cost | -
  Cost: Nested Loops: 3% → 17% of the plan's cost | -
## added, many
Plan B is estimated 9.3× more expensive than plan A (cost 0.600 → 5.600).
Plan B adds an Index Spool and 3 operators below it (89% of its cost).
  Added: Only in B: Index Spool and 3 operators below it | 89% of that plan's cost
  Cost: Key Lookup on orders: 50% → 5% of the plan's cost | -
  Cost: Index Seek on orders: 33% → 4% of the plan's cost | -
  Cost: Nested Loops: 17% → 2% of the plan's cost | -
## removed, many
Plan B is estimated 9.3× cheaper than plan A (cost 5.600 → 0.600).
Plan B has no Index Spool and 3 operators below it (plan A has).
  Removed: Only in A: Index Spool and 3 operators below it | 89% of that plan's cost
  Cost: Key Lookup on orders: 5% → 50% of the plan's cost | -
  Cost: Index Seek on orders: 4% → 33% of the plan's cost | -
  Cost: Nested Loops: 2% → 17% of the plan's cost | -
## warnings
Plan B has plan warnings plan A doesn't: no join predicate, implicit conversion and spills to disk.
  Warning: Implicit conversion on Index Seek on orders | -
  Warning: Spills to disk on Index Seek on orders | -
  Warning: Plan warning: No join predicate | -
  ? Memory: Plan B records a spill warning; plan A does not. | A missing warning does not establish a spill-free execution. These captures alone do not establish equivalent work, the spill’s elapsed cost or cause.
## warnings gone
Plan B runs the same steps as plan A.
  Warning: No longer: implicit conversion on Index Seek on orders | -
  Warning: No longer: spills to disk on Index Seek on orders | -
  Warning: No longer: no join predicate | -
  ? Memory: Plan A records a spill warning; plan B does not. | A missing warning does not establish a spill-free execution. These captures alone do not establish equivalent work, the spill’s elapsed cost or cause.
## one warning
Plan B has a plan warning plan A doesn't: missing statistics.
  Warning: Plan warning: Missing statistics | -
## rows
Plan B runs the same steps as plan A.
  Rows: Index Seek on orders: estimated rows 10 → 5.0K | -
  ? Estimates: On orders, plan A expects 10 rows and plan B expects 5.0K rows. | Different row estimates lead the optimizer to different joins and access paths. They come from different parameter values, newer statistics or a different estimator.
## actual rows
Plan B runs the same steps as plan A.
  Rows: Index Seek on orders: actual rows 10 → 4.0K | -
  ? Estimates: Plan B: estimated 10 rows from orders, got 4.0K. | Estimates this far off lead to the wrong join type, too little memory or a needless scan.
## minor
Plan B seeks ix_orders_customer where plan A seeks ix_orders_customer.
  Access: orders: Index Seek (ix_orders_customer) → Index Seek (minor) (ix_orders_customer) | 33% of the plan's cost in A, 33% in B
  Cost: Key Lookup on orders: 50% → 0% of the plan's cost | -
## engines
These plans come from different engines (SQL Server and PostgreSQL), so their costs aren't comparable.
Plan B joins with Seq Scan where plan A uses Nested Loops.
Plan B has no Key Lookup on orders (plan A has).
  Operator: Nested Loops → Seq Scan | -
  Removed: Only in A: Key Lookup on orders | 50% of that plan's cost
  Removed: Only in A: Index Seek on orders | 33% of that plan's cost
  ? Index: Different indexes on orders. | orders: plan A uses ix_orders_customer and pk_orders, plan B uses no index. If an index was added, dropped or rebuilt between the two plans, that explains it; otherwise the optimizer chose differently because it expected a different number of rows.
## named
query 7 is estimated 6.7× more expensive because it scans orders (100% of its cost) where staging seeks ix_orders_customer and looks up the rows in orders.
  Access: orders: Key Lookup (pk_orders) → Clustered Index Scan (pk_orders) | 50% of the plan's cost in A, 100% in B
  Removed: Only in A: Nested Loops and Index Seek on orders | 50% of that plan's cost
  ? Index: Different indexes on orders. | orders: staging uses ix_orders_customer and pk_orders, query 7 uses pk_orders. If an index was added, dropped or rebuilt between the two plans, that explains it; otherwise the optimizer chose differently because it expected a different number of rows.
## hypothetical
With virtual index is estimated 6.7× cheaper because it seeks ix_orders_customer and looks up the rows in orders where Current plan scans orders (100% of Current plan's cost).
  Access: orders: Clustered Index Scan (pk_orders) → Key Lookup (pk_orders) | 100% of the plan's cost in A, 50% in B
  Added: Only in B: Nested Loops and Index Seek on orders | 50% of that plan's cost
  ? Index: Different indexes on orders. | orders: Current plan uses pk_orders, With virtual index uses ix_orders_customer and pk_orders. If an index was added, dropped or rebuilt between the two plans, that explains it; otherwise the optimizer chose differently because it expected a different number of rows.
## minor steps
Plan B differs from plan A only in minor steps.
seeks into orders
looks up rows in orders
uses Bitmap Heap Scan on orders"#
        );
    }

    #[test]
    fn identical_plans_have_no_changes() {
        let diff = fixture_diff(&seek_plan(), &seek_plan());
        assert!(diff.same_shape && diff.changes.is_empty());
        assert_eq!(diff.matches.len(), 3);
        assert_eq!(diff.headlines, ["Plan B runs the same steps as plan A."]);
    }

    #[test]
    fn a_scan_instead_of_a_seek_leads_the_headlines() {
        let scan = plan(
            ids::MSSQL,
            node("Clustered Index Scan", NodeKind::Scan, Some("shop.orders"), Some("pk_orders"), 4.0, vec![]),
        );
        let diff = crate::fixture_diff_named(&seek_plan(), "Plan 815", &scan, "Plan 685");
        assert_eq!(
            diff.headlines[0],
            "Plan 685 is estimated 6.7× more expensive because it scans orders (100% of its cost) where Plan 815 seeks \
             ix_orders_customer and looks up the rows in orders."
        );
        assert_eq!(diff.changes[0].kind, ChangeKind::Access);
        assert_eq!(diff.changes[0].title, "orders: Key Lookup (pk_orders) → Clustered Index Scan (pk_orders)");
        assert!(diff.changes.iter().any(|c| c.kind == ChangeKind::Removed && c.title == "Only in A: Nested Loops and Index Seek on orders"));
    }

    #[test]
    fn a_new_branch_is_one_change() {
        let sorted = plan(
            ids::MSSQL,
            node(
                "Sort",
                NodeKind::Sort,
                None,
                None,
                2.0,
                vec![node("Compute Scalar", NodeKind::Compute, None, None, 0.5, vec![seek_plan().root])],
            ),
        );
        let diff = fixture_diff(&seek_plan(), &sorted);
        let added: Vec<_> = diff.changes.iter().filter(|c| c.kind == ChangeKind::Added).collect();
        assert_eq!(added.len(), 1, "{:#?}", diff.changes);
        assert_eq!(added[0].title, "Only in B: Sort and Compute Scalar");
        assert!(
            diff.headlines.iter().any(|h| h.starts_with("Plan B adds a Sort and Compute Scalar (")),
            "{:?}",
            diff.headlines
        );
        assert_eq!(diff.only_b.len(), 2);
    }

    #[test]
    fn engines_are_not_compared_by_cost() {
        let pg = plan(ids::POSTGRES, node("Seq Scan", NodeKind::Scan, Some("public.orders"), None, 50.0, vec![]));
        let diff = fixture_diff(&seek_plan(), &pg);
        assert!(!diff.comparable && diff.cost_ratio.is_none());
        assert!(diff.headlines[0].starts_with("These plans come from different engines (SQL Server and PostgreSQL)"));
    }

    #[test]
    fn missing_retained_estimates_do_not_become_zero_row_or_cost_regressions() {
        let mut cached = plan(
            ids::YUGABYTE,
            node("Index Scan", NodeKind::Seek, Some("public.orders"), Some("orders_pkey"), 0.0, vec![]),
        );
        crate::plan_fixture::edit(&mut cached, |cached| {
            cached.root.est_rows = 0.0;
            cached.root.facts_mut().estimated_rows_unavailable = true;
        });
        cached.facts_mut().estimated_cost_unavailable = true;
        let mut current = cached.clone();
        crate::plan_fixture::edit(&mut current, |current| {
            current.root.est_rows = 5_000.0;
            current.root.facts_mut().estimated_rows_unavailable = false;
        });
        current.facts_mut().estimated_cost_unavailable = false;
        crate::plan_fixture::edit(&mut current, |current| {
            current.root.self_cost = 100.0;
            current.root.subtree_cost = 100.0;
            current.total_cost = 100.0;
        });
        let diff = fixture_diff(&cached, &current);
        assert!(diff.same_shape && diff.comparable && diff.cost_ratio.is_none());
        assert!(diff.cost_a.is_none() && diff.cost_b == Some(100.0));
        assert!(diff.changes.is_empty(), "{:?}", diff.changes);
        assert!(diff.scenarios.iter().all(|s| s.kind != crate::plan_compare::ScenarioKind::Estimates));
    }

    #[test]
    fn shares_under_a_limit_use_the_operators_cost() {
        let mut limited = plan(
            ids::POSTGRES,
            node(
                "Limit",
                NodeKind::Other,
                None,
                None,
                0.0,
                vec![node("Seq Scan", NodeKind::Scan, Some("orders"), None, 1000.0, vec![])],
            ),
        );
        crate::plan_fixture::edit(&mut limited, |limited| {
            limited.root.subtree_cost = 5.0;
            limited.total_cost = 5.0;
        });
        limited.compute_self_costs();
        assert_eq!(plan_cost_basis(&limited), 1000.0);
    }

    #[test]
    fn verify_hypothetical_index_detects_virtual_index_adoption_and_cost_reduction() {
        let baseline =
            plan(ids::POSTGRES, node("Seq Scan", NodeKind::Scan, Some("public.orders"), None, 500.0, vec![]));
        let mut hypothetical = plan(
            ids::POSTGRES,
            node(
                "Index Scan",
                NodeKind::Seek,
                Some("public.orders"),
                Some("<13542>btree_orders_customer_id"),
                8.5,
                vec![],
            ),
        );
        hypothetical.facts_mut().virtual_indexes = vec!["<13542>btree_orders_customer_id".into()];
        let verified =
            verify_hypothetical_index_in(baseline, hypothetical, &culprit_portable_roster::builtin_roster()).unwrap();
        assert!(verified.uses_virtual_index);
        assert_eq!(verified.virtual_indexes, vec!["<13542>btree_orders_customer_id"]);
        assert_eq!(verified.used_virtual_indexes, vec!["<13542>btree_orders_customer_id"]);
        assert!(!verified.diff.same_shape);
        assert!(verified.diff.cost_ratio.is_some_and(|r| r < 0.05));

        // If the planner keeps scanning an existing index whose name is a substring of the virtual index name,
        // `uses_virtual_index` must remain false.
        let base_idx = plan(
            ids::POSTGRES,
            node("Index Scan", NodeKind::Seek, Some("public.orders"), Some("orders"), 120.0, vec![]),
        );
        let mut hyp_unchanged = base_idx.clone();
        hyp_unchanged.facts_mut().virtual_indexes = vec!["<13542>btree_orders_customer_id".into()];
        let ignored =
            verify_hypothetical_index_in(base_idx.clone(), hyp_unchanged, &culprit_portable_roster::builtin_roster())
                .unwrap();
        assert!(!ignored.uses_virtual_index);
        assert!(ignored.used_virtual_indexes.is_empty());

        // Schema-qualified or quoted virtual index names match unqualified plan node index names.
        let mut hyp_qualified = plan(
            ids::POSTGRES,
            node("Index Scan", NodeKind::Seek, Some("public.orders"), Some("ix_orders_status"), 9.0, vec![]),
        );
        hyp_qualified.facts_mut().virtual_indexes = vec!["public.\"ix_orders_status\"".into()];
        let matched =
            verify_hypothetical_index_in(base_idx, hyp_qualified, &culprit_portable_roster::builtin_roster()).unwrap();
        assert!(matched.uses_virtual_index);
        assert_eq!(matched.used_virtual_indexes, vec!["public.\"ix_orders_status\""]);
    }
}

#[cfg(test)]
mod reply_admission_tests {
    use super::*;
    use culprit_portable_roster::builtin_roster;

    #[test]
    fn hypothetical_verification_is_an_output_projection_bound_to_its_originals() {
        // A forged wire reply must never become an engine-admissible Rust value.
        trait AmbiguousIfDeserializable<Choice> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfDeserializable<()> for T {}
        impl<T: serde::de::DeserializeOwned> AmbiguousIfDeserializable<u8> for T {}
        let _ = <HypotheticalIndexVerification as AmbiguousIfDeserializable<_>>::check;

        let plan = crate::parse_fixture_plan("QUERY PLAN\n`--SCAN orders").unwrap();
        let reply =
            verify_hypothetical_index_in(plan.clone(), plan, &culprit_portable_roster::builtin_roster()).unwrap();
        let wire = serde_json::to_value(&reply).unwrap();
        assert_eq!(wire["baseline"], serde_json::to_value(reply.baseline()).unwrap());
        assert_eq!(wire["hypothetical"], serde_json::to_value(reply.hypothetical()).unwrap());
        let actual = crate::fixture_diff_named(
            reply.baseline(),
            &t!("core.plan_diff.name.current"),
            reply.hypothetical(),
            &t!("core.plan_diff.name.virtual_index"),
        );
        assert_eq!(wire["diff"], serde_json::to_value(actual).unwrap());
        assert_eq!(wire["diff"], serde_json::to_value(reply.diff()).unwrap());
        let roster = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
        assert_eq!(roster.admit_value(&reply), Ok(()));
    }

    #[test]
    fn comparison_needs_both_owners_before_projecting_the_diff() {
        use culprit_model::{EngineRefusal, Roster};

        let fixtures: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/plan-view.sample.json")).unwrap();
        let roster = builtin_roster();
        let plan = |id: &str| {
            let item = fixtures.as_array().unwrap().iter().find(|item| item["plan"]["engine"] == id).unwrap();
            serde_json::from_value::<Plan>(item["plan"].clone()).unwrap()
        };
        let postgres = plan("postgres");
        let mssql = plan("mssql");
        let compare = |a: &Plan, roster_for_comparison: &Roster| {
            crate::compare_plans_in(
                PlanView::resolve(a, &roster).unwrap(),
                "before",
                PlanView::resolve(&mssql, &roster).unwrap(),
                "after",
                crate::CompareCatalogs::default(),
                roster_for_comparison,
            )
        };
        let admitted = compare(&postgres, &roster).unwrap();
        assert!(!admitted.comparable);
        assert!(admitted.cost_ratio.is_none());
        for (subset, missing) in [
            (culprit_portable_roster::builtin_subset(&[ids::POSTGRES]).unwrap(), "mssql"),
            (culprit_portable_roster::builtin_subset(&[ids::MSSQL]).unwrap(), "postgres"),
            (culprit_portable_roster::builtin_subset(&[]).unwrap(), "postgres"),
        ] {
            let error = compare(&postgres, &subset).unwrap_err();
            let refusal: culprit_model::Error = EngineRefusal::UnknownEngine { tag: missing.into() }.into();
            assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(refusal).unwrap());
        }
        let mut invalid = serde_json::to_value(&postgres).unwrap();
        invalid["native"] = serde_json::json!({"engine": "yugabyte", "facts": {"docdb": {"read_requests": 12}}});
        assert!(Plan::decode_wire(invalid.to_string().as_bytes(), &roster, None).is_err());
    }
}
