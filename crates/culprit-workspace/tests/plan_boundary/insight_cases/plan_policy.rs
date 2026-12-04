use culprit_core::engines::ids;

use super::*;
use culprit_core::i18n;

fn with_inputs(plan: &Plan, check: impl Fn(PlanInput<'_>)) {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
    check(PlanInput::Resolved(PlanView::resolve(plan, &roster).unwrap()));
}

#[test]
fn plan_policy_catalog_inference_matrix() {
    for engine in culprit_portable_roster::builtin_roster().engines().map(|engine| engine.id()) {
        for (qualifiers, whole_read) in [
            (&["sys.objects"][..], engine != ids::MSSQL),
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
            let plan = plan(engine.clone(), root);
            with_inputs(&plan, |input| {
                assert_eq!(whole_read_matters_in(input, &plan.root), whole_read, "{engine} {qualifiers:?}");
            });
        }
    }
}

#[test]
fn plan_policy_date_cast_matrix() {
    for engine in culprit_portable_roster::builtin_roster().engines().map(|engine| engine.id()) {
        for (filter, wrapped) in [
            ("CAST(placed_at AS date) = '2024-01-01'", engine != ids::MSSQL),
            ("CONVERT(date, placed_at) = '2024-01-01'", engine != ids::MSSQL),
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
            let plan = actual(engine.clone(), scan, 900.0);
            with_inputs(&plan, |input| {
                let items = insights_in(input);
                assert_eq!(
                    items.iter().any(|item| item.rule == PortablePlanRule::NonSargable.id()),
                    wrapped,
                    "{engine} {filter}"
                );
                let estimate = items.iter().find(|item| item.rule == PortablePlanRule::Misestimate.id()).unwrap();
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
        actual(ids::MSSQL, scan, 900.0)
    };
    for filter in [
        "CAST(placed_at AS date) = '2024-01-01'",
        "CONVERT(date, placed_at) = '2024-01-01'",
        "(placed_at)::date = '2024-01-01'",
    ] {
        let plan = inspect(filter);
        let mut cx = Cx::from_input(crate::fixture_plan_input(&plan));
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
    let mut cx = Cx::from_input(crate::fixture_plan_input(&plan));
    cx.date_cast_index_use = PROFILE.date_cast_index_use;
    assert_eq!(non_sargable(&cx).len(), 1, "an independently established wrapper still matters");
    assert!(misestimate(&cx)[0].detail.contains(&t!("insight.misestimate.detail.expression")));
}

#[test]
fn plan_policy_parallel_worker_matrix() {
    for engine in culprit_portable_roster::builtin_roster().engines().map(|engine| engine.id()) {
        let mut step = node(0, "Parallel Scan", NodeKind::Parallelism);
        step.act_rows = Some(100_000.0);
        let mut plan = actual(engine.clone(), step, 1000.0);
        with_inputs(&plan, |input| {
            assert!(
                !insights_in(input).iter().any(|item| item.rule == PortablePlanRule::ParallelSkew.id()),
                "{engine}"
            );
        });
        crate::plan_fixture::edit(&mut plan, |plan| {
            plan.root.runtime = Some(culprit_core::NodeRuntime {
                thread_rows: vec![98_000.0, 1000.0, 1000.0, 0.0],
                ..Default::default()
            })
        });
        with_inputs(&plan, |input| {
            let items = insights_in(input);
            let skew = items.iter().find(|item| item.rule == PortablePlanRule::ParallelSkew.id());
            let (unit, workers) = match engine.as_str() {
                "mssql" => ("thread", 4),
                "postgres" => ("process", 5),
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

#[test]
fn plan_policy_declining_worker_rows_withholds_skew_advice() {
    struct TestPlanProfile {
        parallel_worker_rows: Option<ParallelWorkerRows>,
    }
    const PROFILE: TestPlanProfile = TestPlanProfile { parallel_worker_rows: None };

    let mut step = node(0, "Parallel Scan", NodeKind::Parallelism);
    step.act_rows = Some(100_000.0);
    step.runtime =
        Some(culprit_core::NodeRuntime { thread_rows: vec![98_000.0, 1000.0, 1000.0, 0.0], ..Default::default() });
    let plan = actual(ids::MSSQL, step, 1000.0);
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
    let mut cx = Cx::from_input(PlanInput::Resolved(PlanView::resolve(&plan, &roster).unwrap()));
    assert_eq!(parallel_skew(&cx).len(), 1);

    cx.parallel_worker_rows = PROFILE.parallel_worker_rows;
    assert!(parallel_skew(&cx).is_empty());
}

#[test]
fn plan_policy_coverage_matrix() {
    let cases = [
        (None, None, false),
        (None, None, true),
        (Some("mArIaDb"), Some("8.0.17"), false),
        (Some("mariadb"), Some("8.0.18"), true),
        (Some("mysql"), Some("10.6.1-MariaDB"), false),
        (None, Some("10.6.1-MariaDB"), true),
        (None, Some("10.6.1-mariadb"), false),
        (Some("mariadb-prefix"), Some("8.0.18"), false),
        (Some("prefix-mariadb"), None, false),
        (Some(" mariadb "), None, false),
        (Some("timescale"), None, false),
        (Some("TimescaleDB"), None, true),
        (None, Some("5.7.44-log"), false),
        (None, Some("8.0.17"), false),
        (None, Some("8.0.18"), false),
        (None, Some("unreported"), false),
        (None, Some("5.7.44-log"), true),
    ];
    for engine in culprit_portable_roster::builtin_roster().engines().map(|engine| engine.id()) {
        for (case, (flavor, version, actual)) in cases.into_iter().enumerate() {
            let mut plan = plan(engine.clone(), node(0, "Scan", NodeKind::Scan));
            plan.facts_mut().flavor = flavor.map(str::to_owned);
            plan.facts_mut().server_version = version.map(str::to_owned);
            if actual {
                // Actual rows can supply evidence even when the saved kind is estimated.
                crate::plan_fixture::edit(&mut plan, |plan| {
                    plan.root.children.push(node(1, "Read", NodeKind::Scan));
                    plan.root.children[0].act_rows = Some(0.0);
                });
            }
            let key = match (engine.as_str(), actual) {
                ("mssql", false) => Some(catalog_key!("insight.note.mssql_estimated")),
                ("mssql", true) | ("clickhouse", _) => None,
                ("sqlite", _) => Some(catalog_key!("insight.note.sqlite")),
                ("postgres", false) => Some(catalog_key!("insight.note.postgres_estimated")),
                ("postgres", true) => Some(catalog_key!("insight.note.postgres_actual")),
                ("yugabyte", false) => Some(catalog_key!("insight.note.yugabyte_estimated")),
                ("yugabyte", true) => Some(catalog_key!("insight.note.yugabyte_actual")),
                ("mysql", false) if matches!(case, 2 | 4) => Some(catalog_key!("insight.note.mariadb_estimated")),
                ("mysql", true) if matches!(case, 3 | 5) => Some(catalog_key!("insight.note.mariadb_actual")),
                ("mysql", false) if matches!(case, 12 | 13) => Some(catalog_key!("insight.note.mysql_cannot_analyze")),
                ("mysql", false) => Some(catalog_key!("insight.note.mysql_estimated")),
                ("mysql", true) => Some(catalog_key!("insight.note.mysql_actual")),
                _ => unreachable!("built-in engine"),
            };
            with_inputs(&plan, |input| {
                for locale in ["en", "fr"] {
                    i18n::scope(locale, || {
                        assert_eq!(
                            coverage_note_in(input),
                            key.map(|key| i18n::t(key, &[])),
                            "{engine} case {case} {locale}"
                        )
                    });
                }
            });
        }
    }
}

#[test]
fn plan_policy_coverage_precedence_matrix() {
    for engine in culprit_portable_roster::builtin_roster().engines().map(|engine| engine.id()) {
        let mut plan = plan(engine.clone(), node(0, "Sort", NodeKind::Sort));
        if engine == ids::MSSQL {
            let policy = crate::fixture_plan(&plan).policy();
            mark_query_in(&mut plan, "UPDATE STATISTICS app.orders", policy).unwrap();
            assert!(updates_statistics(&plan));
        }
        crate::plan_fixture::edit(&mut plan, |plan| {
            plan.statement = Some("CREATE INDEX example ON orders (id)".into())
        });
        let after_generic = if engine == ids::MSSQL { statistics_note() } else { t!("insight.note.changes_schema") };
        let generic =
            if engine == ids::SQLITE { t!("insight.note.generic_sqlite") } else { t!("insight.note.generic") };
        crate::plan_fixture::edit(&mut plan, |plan| plan.kind = PlanKind::Generic);
        with_inputs(&plan, |input| assert_eq!(coverage_note_in(input).as_ref(), Some(&generic), "{engine}"));
        crate::plan_fixture::edit(&mut plan, |plan| plan.kind = PlanKind::Estimated);
        plan.facts_mut().generic_plan_reason = Some("recorded reason".into());
        crate::plan_fixture::edit(&mut plan, |plan| plan.root.act_rows = Some(1.0));
        with_inputs(&plan, |input| assert_eq!(coverage_note_in(input).as_ref(), Some(&generic), "{engine}"));
        crate::plan_fixture::edit(&mut plan, |plan| {
            plan.kind = PlanKind::Actual;
            plan.root.act_rows = None;
        });
        with_inputs(&plan, |input| assert_eq!(coverage_note_in(input).as_ref(), Some(&after_generic), "{engine}"));
        crate::plan_fixture::edit(&mut plan, |plan| plan.kind = PlanKind::Estimated);
        plan.facts_mut().generic_plan_reason = None;
        with_inputs(&plan, |input| assert_eq!(coverage_note_in(input).as_ref(), Some(&after_generic), "{engine}"));
    }
}

fn assert_fixed_owner_refusal(plan: &Plan, expected: culprit_core::EngineRefusal) {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
    let reader = crate::PlanRoster::new(&roster, &[crate::PlanFormat::Culprit]);
    let error = reader
        .parse(&serde_json::to_string(plan).unwrap(), None, |step, _| {
            if matches!(step, crate::admission::PlanReadStep::Insights | crate::admission::PlanReadStep::Presentation) {
                panic!("refused plan reached {step:?}");
            }
        })
        .unwrap_err();
    assert!(matches!(&error, crate::admission::PlanReadError::Refused(found) if found == &expected));
    let expected = crate::admission::PlanReadError::from(expected).into_error();
    assert_eq!(serde_json::to_value(error.into_error()).unwrap(), serde_json::to_value(expected).unwrap());
}

fn parse_with_fixed_owner(plan: &Plan, fixed_owner: EngineId) -> Vec<culprit_core::PlanInsight> {
    let ids = if plan.engine == fixed_owner { vec![fixed_owner] } else { vec![plan.engine.clone(), fixed_owner] };
    let roster = culprit_portable_roster::builtin_subset(&ids).unwrap();
    let reader = crate::PlanRoster::new(&roster, &[crate::PlanFormat::Culprit]);
    let result = reader.parse(&serde_json::to_string(plan).unwrap(), None, |_, _| {}).unwrap();
    result.insights.as_ref().unwrap().items.clone()
}

fn fixed_owner_sql(items: &[culprit_core::PlanInsight], rule: &str) -> String {
    items
        .iter()
        .find(|item| item.rule.as_str() == rule)
        .unwrap_or_else(|| panic!("missing {rule}: {items:?}"))
        .fix_sql
        .clone()
        .unwrap()
}

#[test]
fn plan_policy_f64_missing_index_hint() {
    let mut scan = node(0, "Scan", NodeKind::Scan);
    scan.object = Some("app.orders".into());
    let mut plan = plan(ids::SQLITE, scan);
    crate::plan_fixture::edit(&mut plan, |plan| {
        plan.index_hints.push(culprit_core::plan::PlanIndexHint {
            target: crate::plan_fixture::relation("app.orders"),
            equality: vec![culprit_core::SqlIdent::new("customer_id").unwrap()],
            inequality: vec![],
            include: vec![culprit_core::SqlIdent::new("status").unwrap()],
            impact_pct: 75.0,
        })
    });
    assert_fixed_owner_refusal(&plan, culprit_core::EngineRefusal::UnknownEngine { tag: "mssql".into() });
    let items = parse_with_fixed_owner(&plan, ids::MSSQL);
    assert_eq!(
        fixed_owner_sql(&items, "missing-index-hint"),
        concat!(
            "CREATE NONCLUSTERED INDEX [IX_orders_customer_id]\n    ON [app].[orders] ([customer_id])\n    INCLUDE ([status]);\n",
            "-- Add WITH (ONLINE = ON) on Enterprise or Azure SQL to keep the table available while it builds.",
        )
    );
}

#[test]
fn plan_policy_f64_eager_spool() {
    let mut spool = node(0, "Index Spool", NodeKind::Spool);
    spool.detail = Some("Eager Spool".into());
    spool.seek_predicate = Some("customer_id = 1".into());
    let mut scan = node(1, "Scan", NodeKind::Scan);
    scan.object = Some("app.orders".into());
    spool.children.push(scan);
    let mut plan = plan(ids::SQLITE, spool);
    let sqlite = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
    assert!(sqlite.resolve(&ids::MSSQL).is_err());
    let reader = crate::PlanRoster::new(&sqlite, &[crate::PlanFormat::Culprit]);
    let admitted = reader.parse(&serde_json::to_string(&plan).unwrap(), None, |_, _| {}).unwrap();
    assert_eq!(admitted.root.kind, NodeKind::Spool);
    assert!(!admitted.insights.unwrap().items.iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id()));
    assert!(
        !insights_in(crate::fixture_plan_input(&plan)).iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id())
    );

    crate::plan_fixture::edit(&mut plan, |plan| plan.engine = ids::MSSQL);
    assert!(
        !insights_in(crate::fixture_plan_input(&plan)).iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id()),
        "a label cannot supply the native fact"
    );
    crate::plan_fixture::edit(&mut plan, |plan| {
        plan.engine = ids::SQLITE;
        {
            plan.root.facts_mut().index_spool = Some(culprit_core::plan_facts::PlanIndexSpool::Eager)
        };
    });
    assert_fixed_owner_refusal(&plan, culprit_core::EngineRefusal::UnknownEngine { tag: "mssql".into() });
    let items = parse_with_fixed_owner(&plan, ids::MSSQL);
    assert!(
        !items.iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id()),
        "a different plan owner cannot interpret the fact"
    );
}

#[test]
fn native_eager_index_spool_preserves_its_advice_bytes() {
    const SHOWPLAN: &str = r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan">
      <BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT customer_id FROM app.orders">
        <QueryPlan>
          <RelOp NodeId="0" PhysicalOp="Index Spool" LogicalOp="Eager Spool" EstimateRows="100" EstimatedTotalSubtreeCost="2">
            <Spool>
              <SeekPredicateNew><SeekKeys><Prefix ScanType="EQ">
                <RangeColumns><ColumnReference Column="customer_id" /></RangeColumns>
                <RangeExpressions><ScalarOperator ScalarString="(1)" /></RangeExpressions>
              </Prefix></SeekKeys></SeekPredicateNew>
              <RelOp NodeId="1" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="100" EstimatedTotalSubtreeCost="1">
                <TableScan><Object Schema="[app]" Table="[orders]" /></TableScan>
              </RelOp>
            </Spool>
          </RelOp>
        </QueryPlan>
      </StmtSimple></Statements></Batch></BatchSequence>
    </ShowPlanXML>"#;

    i18n::scope("en", || {
        let roster = culprit_portable_roster::builtin_subset(&[ids::MSSQL]).unwrap();
        let reader = crate::PlanRoster::new(&roster, crate::admission::BUILTIN_PLAN_FORMATS);
        let plan = reader.parse(SHOWPLAN, None, |_, _| {}).unwrap();
        assert_eq!(plan.root.kind, NodeKind::Spool);
        assert_eq!(plan.root.facts().index_spool, Some(culprit_core::plan_facts::PlanIndexSpool::Eager));
        let expected = culprit_core::PlanInsight {
            rule: MssqlPlanRule::EagerSpool.id(),
            area: InsightArea::Index,
            severity: Severity::Low,
            impact: 1.0,
            fixed_weight: false,
            nodes: vec![0],
            title: "SQL Server builds a temporary index on orders every time this runs".into(),
            detail: concat!(
                "The Index Spool copies 100 rows of orders into a temporary index in tempdb on each run ",
                "and drops it afterwards, because no index fits the lookup on customer_id."
            )
            .into(),
            fix: "Create that index permanently, so the work happens once instead of on every run.".into(),
            fix_sql: Some(
                concat!(
                    "CREATE NONCLUSTERED INDEX [IX_orders_customer_id]\n    ON [app].[orders] ([customer_id]);\n",
                    "-- Add WITH (ONLINE = ON) on Enterprise or Azure SQL to keep the table available while it builds."
                )
                .into(),
            ),
            verify: "Explain again: the Index Spool is gone and the lookup seeks the new index.".into(),
            index_hint: None,
            scan_context: Some(false),
        };
        let expected = serde_json::to_vec(&expected).unwrap();
        let saved = reader.parse(&serde_json::to_string(&plan).unwrap(), None, |_, _| {}).unwrap();
        for items in [
            plan.insights.as_ref().unwrap().items.clone(),
            saved.insights.as_ref().unwrap().items.clone(),
            insights_in(crate::fixture_plan_input(&crate::parse_fixture_plan(SHOWPLAN).unwrap())),
        ] {
            let actual = items.iter().find(|item| item.rule == MssqlPlanRule::EagerSpool.id()).unwrap();
            assert_eq!(serde_json::to_vec(&actual).unwrap(), expected);
        }

        let lazy = reader.parse(&SHOWPLAN.replace("Eager Spool", "Lazy Spool"), None, |_, _| {}).unwrap();
        assert_eq!(lazy.root.kind, NodeKind::Spool);
        assert!(lazy.root.facts().index_spool.is_none());
        assert!(!lazy.insights.as_ref().unwrap().items.iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id()));
    });
}

#[test]
fn plan_policy_f64_join_buffer() {
    let mut scan = filtered_scan(0, "Table scan", "app.orders", "orders.customer_id = customers.id");
    scan.facts_mut().join_buffer = Some("hash join".into());
    let mut plan = plan(ids::SQLITE, scan);
    assert_fixed_owner_refusal(&plan, culprit_core::EngineRefusal::UnknownEngine { tag: "mysql".into() });
    let items = parse_with_fixed_owner(&plan, ids::MYSQL);
    assert_eq!(
        fixed_owner_sql(&items, "join-buffer"),
        "CREATE INDEX `ix_orders_customer_id`\n    ON `app`.`orders` (`customer_id`)\n    ALGORITHM=INPLACE LOCK=NONE;"
    );
    crate::plan_fixture::edit(&mut plan, |plan| {
        plan.root.facts_mut().possible_index_names = vec!["by_customer".into()]
    });
    assert_fixed_owner_refusal(&plan, culprit_core::EngineRefusal::UnknownEngine { tag: "mysql".into() });
    let items = parse_with_fixed_owner(&plan, ids::MYSQL);
    assert_eq!(fixed_owner_sql(&items, "join-buffer"), "ANALYZE TABLE `app`.`orders`;");
}

#[test]
fn plan_policy_f64_heap_fetches() {
    use crate::admission::{PlanReadError, PlanRoster};
    use culprit_core::EngineRefusal;

    let mut scan = node(0, "Index Only Scan", NodeKind::Seek);
    scan.object = Some("app.orders".into());
    scan.act_rows = Some(10_000.0);
    scan.facts_mut().heap_fetches = Some(5_000.0);
    let mut plan = plan(ids::SQLITE, scan);
    let forged = serde_json::to_string(&plan).unwrap();
    let restricted = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
    let full = culprit_portable_roster::builtin_roster();
    let formats = [crate::PlanFormat::Culprit];
    // The raw counter requires its producer before numeric normalization.
    for roster in [&restricted, &full] {
        let reader = PlanRoster::new(roster, &formats);
        let error = reader.parse(&forged, None, |step, _| panic!("refused plan reached {step:?}")).unwrap_err();
        assert!(matches!(&error, PlanReadError::Refused(EngineRefusal::InvalidSource)));
        let error = error.into_error();
        assert!(error.diagnostic().and_then(|diagnostic| diagnostic.locator()).is_none());
        assert_eq!(
            serde_json::to_value(error).unwrap(),
            serde_json::json!({
                "code": "invalid_input",
                "message": "The telemetry source returned missing, invalid or unsupported fields.",
                "hint": null
            }),
        );
    }

    crate::plan_fixture::edit(&mut plan, |plan| plan.engine = ids::POSTGRES);
    let reader = PlanRoster::new(&full, &formats);
    let admitted = reader.parse(&serde_json::to_string(&plan).unwrap(), None, |_, _| {}).unwrap();
    assert_eq!(
        fixed_owner_sql(&admitted.insights.as_ref().unwrap().items, "heap-fetches"),
        "VACUUM (ANALYZE) app.orders;"
    );
}
