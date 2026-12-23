use culprit_model::{
    PortablePlanRule, Severity,
    plan::{NodeKind, PlanKind},
    t,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::engine_ids as ids;

use super::*;
use culprit_model::{DateCastIndexUse, catalog_key};
use culprit_model::{EngineRefusal, i18n};
use culprit_plans::{PlanReadError, PlanReadStep, PlanSource, read_plan_in};

fn with_inputs(plan: &Plan, check: impl Fn(PlanInput<'_>)) {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
    let view = PlanView::resolve(plan, &roster).unwrap();
    check(view.into());
}

#[test]
fn mismatched_policy_is_refused_before_analysis_or_codec_selection() {
    let postgres = plan(ids::POSTGRES, node(0, "Scan", NodeKind::Scan));
    let registration = culprit_portable_roster::PLAN_REGISTRATIONS.iter().find(|r| r.id == &ids::POSTGRES).unwrap();
    let wrong = &culprit_mssql_portable::PLAN_POLICY;
    assert!(matches!(PlanInput::for_policy(postgres.portable(), *wrong), Err(EngineRefusal::InvalidSource)));

    let mismatched = culprit_model::plan::PlanRegistration { policy: wrong, ..*registration };
    let scope = culprit_plans::PlanScope { registrations: &[mismatched], admission: None };
    assert!(matches!(scope.open(&postgres), Err(EngineRefusal::InvalidSource)));
    assert!(matches!(scope.open_pair(&postgres, &postgres), Err(EngineRefusal::InvalidSource)));
    assert_eq!(scope.require_codec(&ids::POSTGRES, "any"), Err(EngineRefusal::InvalidSource));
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
                let items = culprit_plans::insights::insights_in(input);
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
    let inspect = |filter: &str| {
        let mut scan = filtered_scan(0, "Table Scan", "app.orders", filter);
        scan.est_rows = 10_000.0;
        actual(ids::MSSQL, scan, 900.0)
    };
    let inspect_with_unknown_cast = |plan: &Plan| {
        let policy = fixture_policy(plan, Some(DateCastIndexUse::Unknown), false);
        culprit_plans::insights::insights_in(PlanInput::for_policy(plan.portable(), policy).unwrap())
    };
    for filter in [
        "CAST(placed_at AS date) = '2024-01-01'",
        "CONVERT(date, placed_at) = '2024-01-01'",
        "(placed_at)::date = '2024-01-01'",
    ] {
        let plan = inspect(filter);
        let items = inspect_with_unknown_cast(&plan);
        let rule = |rule| items.iter().any(|item| item.rule == rule);
        assert!(!rule(PortablePlanRule::NonSargable.id()), "{filter}");
        assert!(!rule(PortablePlanRule::ScanFilter.id()), "{filter}");
        let estimate = items.iter().find(|item| item.rule == PortablePlanRule::Misestimate.id()).unwrap();
        assert!(!estimate.detail.contains(&t!("insight.misestimate.detail.expression")), "{filter}");
        assert_eq!(estimate.fix, t!("insight.misestimate.fix.below"), "{filter}");
        assert_eq!(estimate.fix_sql, None, "{filter}");
    }
    let plan = inspect("CAST(placed_at AS date) = '2024-01-01' AND LOWER(status) = 'open'");
    let items = inspect_with_unknown_cast(&plan);
    assert_eq!(items.iter().filter(|item| item.rule == PortablePlanRule::NonSargable.id()).count(), 1);
    let estimate = items.iter().find(|item| item.rule == PortablePlanRule::Misestimate.id()).unwrap();
    assert!(estimate.detail.contains(&t!("insight.misestimate.detail.expression")));
}

#[test]
fn plan_policy_parallel_worker_matrix() {
    for engine in culprit_portable_roster::builtin_roster().engines().map(|engine| engine.id()) {
        let mut step = node(0, "Parallel Scan", NodeKind::Parallelism);
        step.act_rows = Some(100_000.0);
        let mut plan = actual(engine.clone(), step, 1000.0);
        with_inputs(&plan, |input| {
            assert!(
                !culprit_plans::insights::insights_in(input)
                    .iter()
                    .any(|item| item.rule == PortablePlanRule::ParallelSkew.id()),
                "{engine}"
            );
        });
        crate::plan_boundary::fixture::edit(&mut plan, |plan| {
            plan.root.runtime = Some(culprit_model::actual::NodeRuntime {
                thread_rows: vec![98_000.0, 1000.0, 1000.0, 0.0],
                ..Default::default()
            })
        });
        with_inputs(&plan, |input| {
            let items = culprit_plans::insights::insights_in(input);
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
    let mut step = node(0, "Parallel Scan", NodeKind::Parallelism);
    step.act_rows = Some(100_000.0);
    step.runtime = Some(culprit_model::actual::NodeRuntime {
        thread_rows: vec![98_000.0, 1000.0, 1000.0, 0.0],
        ..Default::default()
    });
    let plan = actual(ids::MSSQL, step, 1000.0);
    assert!(insight_items(&plan).iter().any(|item| item.rule == PortablePlanRule::ParallelSkew.id()));
    let policy = fixture_policy(&plan, None, true);
    let items = culprit_plans::insights::insights_in(PlanInput::for_policy(plan.portable(), policy).unwrap());
    assert!(!items.iter().any(|item| item.rule == PortablePlanRule::ParallelSkew.id()));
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
                crate::plan_boundary::fixture::edit(&mut plan, |plan| {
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
            let policy = crate::fixture_admission::admit_plan(&plan).policy();
            mark_query_with(&mut plan, "UPDATE STATISTICS app.orders", policy, builtin_analysis_policies()).unwrap();
            assert!(plan.facts().statistics_maintenance.is_some());
        }
        crate::plan_boundary::fixture::edit(&mut plan, |plan| {
            plan.statement = Some("CREATE INDEX example ON orders (id)".into())
        });
        let after_generic = if engine == ids::MSSQL {
            statistics_maintenance_note(
                crate::fixture_admission::fixture_engine(ids::MSSQL).plan_policy(),
                "UPDATE STATISTICS app.orders",
                builtin_analysis_policies(),
            )
            .unwrap()
        } else {
            t!("insight.note.changes_schema")
        };
        let generic =
            if engine == ids::SQLITE { t!("insight.note.generic_sqlite") } else { t!("insight.note.generic") };
        crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.kind = PlanKind::Generic);
        with_inputs(&plan, |input| assert_eq!(coverage_note_in(input).as_ref(), Some(&generic), "{engine}"));
        crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.kind = PlanKind::Estimated);
        plan.facts_mut().generic_plan_reason = Some("recorded reason".into());
        crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.root.act_rows = Some(1.0));
        with_inputs(&plan, |input| assert_eq!(coverage_note_in(input).as_ref(), Some(&generic), "{engine}"));
        crate::plan_boundary::fixture::edit(&mut plan, |plan| {
            plan.kind = PlanKind::Actual;
            plan.root.act_rows = None;
        });
        with_inputs(&plan, |input| assert_eq!(coverage_note_in(input).as_ref(), Some(&after_generic), "{engine}"));
        crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.kind = PlanKind::Estimated);
        plan.facts_mut().generic_plan_reason = None;
        with_inputs(&plan, |input| assert_eq!(coverage_note_in(input).as_ref(), Some(&after_generic), "{engine}"));
    }
}

fn assert_excluded_owner(plan: &Plan) {
    let sqlite = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
    let refusal = EngineRefusal::UnknownEngine { tag: plan.engine.as_str().into() };
    let bytes = plan.encode_wire_pretty().unwrap();
    let error = read_plan_in(&bytes, PlanSource::Detect, true, crate::plan_io::scope(&sqlite), |step, _| {
        panic!("refused plan reached {step:?}")
    })
    .unwrap_err();
    assert!(matches!(&error, PlanReadError::Refused(found) if found == &refusal));
    assert_eq!(
        serde_json::to_value(error.into_error()).unwrap(),
        serde_json::to_value(PlanReadError::from(refusal).into_error()).unwrap(),
    );
}

/// The old mixed-owner fixture is still representable on the wire, and cannot reach presentation.
fn assert_foreign_facts_are_refused(plan: &Plan) {
    assert_ne!(plan.engine_id(), &ids::SQLITE);
    let mut wire = serde_json::to_value(plan).unwrap();
    wire["engine"] = "sqlite".into();
    let forged = wire.to_string();
    let restricted = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
    let full = culprit_portable_roster::builtin_roster();
    for roster in [&restricted, &full] {
        let error = read_plan_in(&forged, PlanSource::Detect, true, crate::plan_io::scope(roster), |step, _| {
            assert_eq!(step, PlanReadStep::Codec, "foreign facts cannot reach presentation")
        })
        .unwrap_err();
        assert!(matches!(&error, PlanReadError::Invalid(_)));
        let error = error.into_error();
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert!(error.diagnostic().and_then(|diagnostic| diagnostic.locator()).is_none());
    }
}

fn replay_registered(plan: &Plan) -> Vec<PlanInsight> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(plan.engine_id())).unwrap();
    let wire = plan.encode_wire_pretty().unwrap();
    let result = read_plan_in(&wire, PlanSource::Detect, true, crate::plan_io::scope(&roster), |_, _| {}).unwrap();
    result.insights.as_ref().unwrap().items.clone()
}

fn fixed_owner_sql(plan: &Plan, items: &[culprit_model::plan::PlanInsight], rule: &str) -> String {
    let item =
        items.iter().find(|item| item.rule.as_str() == rule).unwrap_or_else(|| panic!("missing {rule}: {items:?}"));
    granted_advice(plan.engine_id(), item.fix_sql.as_ref()).unwrap()
}

#[test]
fn plan_policy_f64_missing_index_hint() {
    let mut scan = node(0, "Scan", NodeKind::Scan);
    scan.object = Some("app.orders".into());
    let mut plan = plan(ids::MSSQL, scan);
    crate::plan_boundary::fixture::edit(&mut plan, |plan| {
        plan.index_hints.push(culprit_model::plan::PlanIndexHint {
            target: crate::plan_boundary::fixture::relation("app.orders"),
            equality: vec![culprit_model::SqlIdent::new("customer_id").unwrap()],
            inequality: vec![],
            include: vec![culprit_model::SqlIdent::new("status").unwrap()],
            impact_pct: 75.0,
        })
    });
    assert_excluded_owner(&plan);
    assert_foreign_facts_are_refused(&plan);
    let items = replay_registered(&plan);
    assert_eq!(
        fixed_owner_sql(&plan, &items, "missing-index-hint"),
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
    let reader = crate::plan_io::scope(&sqlite);
    let admitted =
        read_plan_in(&plan.encode_wire_pretty().unwrap(), PlanSource::Detect, true, reader, |_, _| {}).unwrap();
    assert_eq!(admitted.root.kind, NodeKind::Spool);
    assert!(!admitted.insights.as_ref().unwrap().items.iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id()));
    assert!(!insight_items(&plan).iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id()));

    crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.engine = ids::MSSQL);
    assert!(
        !insight_items(&plan).iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id()),
        "a label cannot supply the native fact"
    );
    crate::plan_boundary::fixture::edit(&mut plan, |plan| {
        plan.engine = ids::MSSQL;
        plan.root.facts_mut().index_spool = Some(culprit_model::plan::facts::PlanIndexSpool::Eager);
    });
    assert_excluded_owner(&plan);
    assert_foreign_facts_are_refused(&plan);
    assert!(replay_registered(&plan).iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id()));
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
        let reader = crate::plan_io::scope(&roster);
        let plan = read_plan_in(SHOWPLAN, PlanSource::Detect, true, reader, |_, _| {}).unwrap();
        assert_eq!(plan.root.kind, NodeKind::Spool);
        assert_eq!(plan.root.facts().index_spool, Some(culprit_model::plan::facts::PlanIndexSpool::Eager));
        let expected = culprit_model::plan::PlanInsight {
            rule: MssqlPlanRule::EagerSpool.id(),
            area: InsightArea::Index,
            severity: Severity::Low,
            impact: 1.0,
            fixed_weight: false,
            nodes: vec![0],
            title: culprit_model::i18n::ReportText::display_only(
                "SQL Server builds a temporary index on orders every time this runs",
            ),
            detail: culprit_model::i18n::ReportText::display_only(concat!(
                "The Index Spool copies 100 rows of orders into a temporary index in tempdb on each run ",
                "and drops it afterwards, because no index fits the lookup on customer_id."
            )),
            fix: culprit_model::i18n::ReportText::display_only(
                "Create that index permanently, so the work happens once instead of on every run.",
            ),
            fix_sql: roster.require(plan.engine_id()).unwrap().plan_policy().index_advice(
                &["app", "orders"],
                &["customer_id".into()],
                &[],
                None,
            ),
            verify: culprit_model::i18n::ReportText::display_only(
                "Explain again: the Index Spool is gone and the lookup seeks the new index.",
            ),
            index_hint: None,
            scan_context: Some(false),
        };
        let expected = serde_json::to_vec(&expected).unwrap();
        let saved =
            read_plan_in(&serde_json::to_string(&plan).unwrap(), PlanSource::Detect, true, reader, |_, _| {}).unwrap();
        for items in [
            plan.insights.as_ref().unwrap().items.clone(),
            saved.insights.as_ref().unwrap().items.clone(),
            insight_items(&crate::fixture_admission::parse_plan_fixture(SHOWPLAN).unwrap()),
        ] {
            let actual = items.iter().find(|item| item.rule == MssqlPlanRule::EagerSpool.id()).unwrap();
            assert_eq!(serde_json::to_vec(&actual).unwrap(), expected);
            assert_eq!(
                granted_advice(plan.engine_id(), actual.fix_sql.as_ref()).as_deref(),
                Some(concat!(
                    "CREATE NONCLUSTERED INDEX [IX_orders_customer_id]\n    ON [app].[orders] ([customer_id]);\n",
                    "-- Add WITH (ONLINE = ON) on Enterprise or Azure SQL to keep the table available while it builds."
                )),
            );
        }

        let lazy =
            read_plan_in(&SHOWPLAN.replace("Eager Spool", "Lazy Spool"), PlanSource::Detect, true, reader, |_, _| {})
                .unwrap();
        assert_eq!(lazy.root.kind, NodeKind::Spool);
        assert!(lazy.root.facts().index_spool.is_none());
        assert!(!lazy.insights.as_ref().unwrap().items.iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id()));
    });
}

#[test]
fn plan_policy_f64_join_buffer() {
    let mut scan = filtered_scan(0, "Table scan", "app.orders", "orders.customer_id = customers.id");
    scan.facts_mut().join_buffer = Some("hash join".into());
    let mut plan = plan(ids::MYSQL, scan);
    assert_excluded_owner(&plan);
    assert_foreign_facts_are_refused(&plan);
    let items = replay_registered(&plan);
    assert_eq!(
        fixed_owner_sql(&plan, &items, "join-buffer"),
        "CREATE INDEX `ix_orders_customer_id`\n    ON `app`.`orders` (`customer_id`)\n    ALGORITHM=INPLACE LOCK=NONE;"
    );
    crate::plan_boundary::fixture::edit(&mut plan, |plan| {
        plan.root.facts_mut().possible_index_names = vec!["by_customer".into()]
    });
    assert_excluded_owner(&plan);
    assert_foreign_facts_are_refused(&plan);
    let items = replay_registered(&plan);
    assert_eq!(fixed_owner_sql(&plan, &items, "join-buffer"), "ANALYZE TABLE `app`.`orders`;");
}

#[test]
fn plan_policy_f64_heap_fetches() {
    let mut scan = node(0, "Index Only Scan", NodeKind::Seek);
    scan.object = Some("app.orders".into());
    scan.act_rows = Some(10_000.0);
    scan.facts_mut().heap_fetches = Some(5_000.0);
    let plan = plan(ids::POSTGRES, scan);
    assert_foreign_facts_are_refused(&plan);
    let full = culprit_portable_roster::builtin_roster();
    let admitted = read_plan_in(
        &plan.encode_wire_pretty().unwrap(),
        PlanSource::Detect,
        true,
        crate::plan_io::scope(&full),
        |_, _| {},
    )
    .unwrap();
    assert_eq!(
        fixed_owner_sql(&admitted, &admitted.insights.as_ref().unwrap().items, "heap-fetches"),
        "VACUUM (ANALYZE) app.orders;"
    );
}

fn fixture_policy(
    plan: &Plan,
    date_cast: Option<DateCastIndexUse>,
    decline_worker_rows: bool,
) -> culprit_model::PlanPolicy {
    let base = crate::fixture_admission::admit_plan(plan).policy();
    let plan = Box::leak(Box::new(culprit_model::PlanProfile {
        system_relation: base.plan.system_relation,
        logical_table_row_estimates: base.plan.logical_table_row_estimates,
        plan_work_threshold: base.plan.plan_work_threshold,
        infer_unqualified_catalog_objects: base.plan.infer_unqualified_catalog_objects,
        date_cast_index_use: date_cast.unwrap_or(base.plan.date_cast_index_use),
        parallel_worker_rows: if decline_worker_rows { None } else { base.plan.parallel_worker_rows },
        plan_export_flavor_labels: base.plan.plan_export_flavor_labels,
        coverage_wording: base.plan.coverage_wording,
        leading_wildcard_advice: base.plan.leading_wildcard_advice,
        non_sargable_advice: base.plan.non_sargable_advice,
        statistics_advice: base.plan.statistics_advice,
        spill_advice: base.plan.spill_advice,
        query_work: base.plan.query_work,
        unsupported_format: base.plan.unsupported_format,
        deadlock_retry_detail: base.plan.deadlock_retry_detail,
        deadlock_limitation: base.plan.deadlock_limitation,
        keeps_deadlock_collection_sentence: base.plan.keeps_deadlock_collection_sentence,
        dialect: base.plan.dialect,
        parent_advice_kinds: base.plan.parent_advice_kinds,
        table_dialects: base.plan.table_dialects,
        native_plan_extension: base.plan.native_plan_extension,
        native_plan_save_label: base.plan.native_plan_save_label,
        native_plan_save_hint: base.plan.native_plan_save_hint,
        at_prefixed_compiled_parameters: base.plan.at_prefixed_compiled_parameters,
        primary_key_size_note: base.plan.primary_key_size_note,
        distributed_query_workers: base.plan.distributed_query_workers,
        plans_may_be_generic: base.plan.plans_may_be_generic,
        plan_omits_filter_predicates: base.plan.plan_omits_filter_predicates,
        supports_plan_trigger_timings: base.plan.supports_plan_trigger_timings,
        deadlock_key_lookup_uses_rcsi: base.plan.deadlock_key_lookup_uses_rcsi,
        deadlock_write_lock_hint_sql: base.plan.deadlock_write_lock_hint_sql,
        has_uncosted_plan_sort_and_temp_steps: base.plan.has_uncosted_plan_sort_and_temp_steps,
        supports_memory_grant_feedback: base.plan.supports_memory_grant_feedback,
        nested_loop_conditions_support_cross_join_inference: base
            .plan
            .nested_loop_conditions_support_cross_join_inference,
        redact_database_qualifiers: base.plan.redact_database_qualifiers,
        preserve_subplan_references: base.plan.preserve_subplan_references,
        redact_function_to_two_parts: base.plan.redact_function_to_two_parts,
        redact_parameter_type: base.plan.redact_parameter_type,
        xml_plan_redaction: base.plan.xml_plan_redaction,
        plan_operators: base.plan.plan_operators,
        plan_text_labels: base.plan.plan_text_labels,
        plan_text_measures: base.plan.plan_text_measures,
        plan_trailing_metric_keys: base.plan.plan_trailing_metric_keys,
        plan_json_keys: base.plan.plan_json_keys,
        plan_json_enums: base.plan.plan_json_enums,
        plan_prop_keys: base.plan.plan_prop_keys,
        plan_prop_enums: base.plan.plan_prop_enums,
        plan_fact_enums: base.plan.plan_fact_enums,
        plan_fact_catalog_keys: base.plan.plan_fact_catalog_keys,
        plan_ident_keep_parts: base.plan.plan_ident_keep_parts,
        plan_text_syntax: base.plan.plan_text_syntax,
        plan_sensitive_operators: base.plan.plan_sensitive_operators,
        plan_synthetic_targets: base.plan.plan_synthetic_targets,
        plan_table_operators: base.plan.plan_table_operators,
        plan_safe_descriptions: base.plan.plan_safe_descriptions,
        plan_object_labels: base.plan.plan_object_labels,
    }));
    culprit_model::PlanPolicy { plan, ..base }
}
