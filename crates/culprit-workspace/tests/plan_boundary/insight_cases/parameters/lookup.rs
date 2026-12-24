use culprit_core::analysis::plan_presentation::PlanInput;
use culprit_model::plan::NativeRuntimeInputRelation;
use culprit_model::{
    Severity,
    plan::{
        NodeKind, PlanKind,
        facts::{PlanParameter, PlanParameterComparison as Comparison, PlanParameterContext, PlanParameterIssue},
    },
    t,
};
use culprit_plans::{
    Scenario,
    plan_compare::{NativeRuntimeInputPair, compare_native_pair_in},
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::engine_ids as ids;

use super::*;

fn lookup_plan() -> Plan {
    let mut plan = parameterized_seek();
    let mut seek = plan.root.clone();
    seek.id = 1;
    seek.facts_mut().parallel_operator = Some(false);
    seek.facts_mut().table_alias = Some("r".into());
    let mut lookup = measured(2, "Key Lookup", NodeKind::Lookup, 1.0, 10_000.0, 10_000.0);
    lookup.object = seek.object.clone();
    lookup.index = Some("pk_orders".into());
    lookup.seek_predicate = Some("orders.id = r.id".into());
    lookup.facts_mut().parallel_operator = Some(false);
    lookup.facts_mut().serial_execution_count = Some("10000".into());
    lookup.facts_mut().table_alias = Some("r".into());
    lookup.runtime = Some(culprit_model::actual::NodeRuntime { logical_reads: Some(30_000.0), ..Default::default() });
    let mut join = measured(0, "Nested Loops", NodeKind::Join, 100.0, 10_000.0, 1.0);
    join.facts_mut().inner_join = Some(true);
    join.facts_mut().parallel_operator = Some(false);
    join.facts_mut().serial_execution_count = Some("1".into());
    join.children = vec![seek, lookup];
    crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.root = join);
    let context = plan.facts_mut().parameter_context.as_mut().unwrap();
    context.uses[0].node_id = 1;
    context.parameters[0].integer_values_equal = Some(false);
    context.retrieved_from_cache = Some(true);
    plan
}

fn lookup_insight(plan: &Plan) -> PlanInsight {
    insight_items(plan)
        .into_iter()
        .find(|insight| insight.rule == MssqlPlanRule::KeyLookups.id())
        .expect("ordinary measured lookup work")
}

fn assert_ordinary(plan: &Plan, case: &str) {
    let mut ordinary = plan.clone();
    ordinary.facts_mut().parameter_context = None;
    let observed = insight_items(plan).into_iter().find(|insight| insight.rule == MssqlPlanRule::KeyLookups.id());
    let expected = insight_items(&ordinary).into_iter().find(|insight| insight.rule == MssqlPlanRule::KeyLookups.id());
    assert_eq!(
        serde_json::to_value(observed).unwrap(),
        serde_json::to_value(expected).unwrap(),
        "{case}: insufficient parameter attribution keeps the complete ordinary lookup explanation"
    );
}

fn counterpart_scan(lookup: &Plan) -> Plan {
    let mut scan = lookup.root.children[0].clone();
    scan.id = 3;
    scan.kind = NodeKind::Scan;
    scan.op = "Clustered Index Scan".into();
    scan.seek_predicate = None;
    scan.runtime = Some(culprit_model::actual::NodeRuntime { logical_reads: Some(2_000.0), ..Default::default() });
    actual(lookup.engine.clone(), scan, 400.0)
}

/// What a comparison of two runs with the same inputs says about the repeated lookup.
fn lookup_read_comparison(a: &Plan, b: &Plan) -> Option<Scenario> {
    let [a, b] = [a, b].map(|plan| {
        let mut plan = plan.clone();
        crate::plan_boundary::fixture::edit(&mut plan, |plan| {
            plan.statement = Some("SELECT * FROM dbo.orders AS r WHERE r.customer = @customer".into())
        });
        plan
    });
    let [a, b] = [&a, &b].map(|plan| PlanInput::from_view(crate::fixture_admission::admit_plan(plan)).portable());
    let pair = NativeRuntimeInputPair::from_native(a.wire(), b.wire(), NativeRuntimeInputRelation::Same);
    let compared = compare_native_pair_in(pair, a, b, "Reused", "Scan", Default::default());
    let title = t!("core.plan_compare.scalar_reuse.title", reused = "Reused", scan = "Scan");
    compared.unwrap().scenarios.into_iter().find(|scenario| scenario.title == title)
}

#[test]
fn equal_bound_integers_qualify_only_measured_lookup_work_and_keep_ordinary_single_plan_advice() {
    for comparison in [Comparison::SameRepresentation, Comparison::DifferentRepresentation] {
        let mut plan = lookup_plan();
        let parameter = &mut plan.facts_mut().parameter_context.as_mut().unwrap().parameters[0];
        parameter.comparison = comparison;
        parameter.integer_values_equal = Some(true);
        assert_ordinary(&plan, "equal compiled/runtime integers");
        let observed = lookup_read_comparison(&plan, &counterpart_scan(&plan))
            .expect("equal values do not erase original measured operator work");
        assert_eq!((observed.a, observed.b), (Some(2), Some(3)));
        let detail = observed.detail.unwrap();
        let count = culprit_model::format::count;
        assert!(detail.starts_with(&t!(
            "core.plan_compare.scalar_reuse.detail",
            reused = "Reused",
            scan = "Scan",
            executions = count(10_000.0),
            lookup_reads = count(30_000.0),
            scan_reads = count(2_000.0)
        )));
        assert!(detail.contains(&t!("core.plan_compare.scalar_reuse.equal_compile_input")));
    }
    let unequal = lookup_plan();
    let observed = lookup_read_comparison(&unequal, &counterpart_scan(&unequal)).unwrap();
    assert!(!observed.detail.unwrap().contains(&t!("core.plan_compare.scalar_reuse.equal_compile_input")));
    assert_eq!(lookup_insight(&unequal).verify, t!("insight.parameter_lookup.verify"));
}

#[test]
fn equal_inputs_cannot_replace_unknown_binding_healthy_estimates_or_native_work_guards() {
    for case in [
        "integer-unknown",
        "no-context",
        "healthy-estimate",
        "cache-unknown",
        "missing-use",
        "duplicate-node",
        "parallel",
        "lookup-output",
        "scan-output",
        "scan-reads-missing",
        "immaterial-reads",
    ] {
        let mut plan = lookup_plan();
        plan.facts_mut().parameter_context.as_mut().unwrap().parameters[0].integer_values_equal = Some(true);
        let mut scan = counterpart_scan(&plan);
        match case {
            "integer-unknown" => {
                plan.facts_mut().parameter_context.as_mut().unwrap().parameters[0].integer_values_equal = None
            }
            "no-context" => plan.facts_mut().parameter_context = None,
            "healthy-estimate" => {
                crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                    plan.root.children[0].est_rows = 10_000.0;
                    plan.root.children[0].facts_mut().access_rows.as_mut().unwrap().estimated_per_execution =
                        Some(10_000.0);
                });
            }
            "cache-unknown" => plan.facts_mut().parameter_context.as_mut().unwrap().retrieved_from_cache = None,
            "missing-use" => plan.facts_mut().parameter_context.as_mut().unwrap().uses.clear(),
            "duplicate-node" => {
                let mut invalid = plan.portable().clone();
                invalid.root.children[1].id = 1;
                assert!(culprit_portable_roster::BuiltinPlan::new(invalid).is_err());
                continue;
            }
            "parallel" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[0].facts_mut().parallel_operator = Some(true)
            }),
            "lookup-output" => {
                crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.root.children[1].act_rows = Some(9999.0))
            }
            "scan-output" => crate::plan_boundary::fixture::edit(&mut scan, |scan| scan.root.act_rows = Some(9999.0)),
            "scan-reads-missing" => crate::plan_boundary::fixture::edit(&mut scan, |scan| {
                scan.root.runtime.as_mut().unwrap().logical_reads = None
            }),
            "immaterial-reads" => crate::plan_boundary::fixture::edit(&mut scan, |scan| {
                scan.root.runtime.as_mut().unwrap().logical_reads = Some(29_000.0)
            }),
            _ => unreachable!(),
        }
        assert!(lookup_read_comparison(&plan, &scan).is_none(), "{case}");
        assert_ordinary(&plan, case);
    }
}

#[test]
fn exact_cached_integer_seek_and_lookup_populations_enrich_the_existing_public_lookup_advice() {
    let plan = lookup_plan();
    let actual = lookup_insight(&plan);
    let mut ordinary = plan.clone();
    ordinary.facts_mut().parameter_context = None;
    let ordinary = lookup_insight(&ordinary);
    assert_eq!(
        (actual.title.as_str(), actual.severity, actual.impact),
        (ordinary.title.as_str(), ordinary.severity, ordinary.impact)
    );
    assert_eq!(actual.nodes, vec![2, 1, 0]);
    assert_eq!(
        actual.detail,
        format!(
            "{} {} {}",
            ordinary.detail,
            t!(
                "insight.parameter_lookup.detail",
                parameter = parameter_label_for_test(),
                estimated = "100",
                actual = "10K",
                operator_id = "2",
                executions = "10K",
                reads = "30K"
            ),
            t!("insight.parameter_lookup.limit")
        )
    );
    assert_eq!(actual.fix, t!("insight.parameter_lookup.fix", covering = ordinary.fix));
    assert_eq!(actual.verify, t!("insight.parameter_lookup.verify"));
    assert!(actual.fix_sql.is_none());
    let context = context_insight(&plan).unwrap();
    assert_eq!((context.severity, context.impact), (Severity::Low, 0.0), "the native context is still informational");
}

#[test]
fn healthy_equal_unknown_or_unbound_parameter_context_keeps_the_ordinary_lookup_alternative() {
    for case in [
        "accurate",
        "same",
        "integer-equal",
        "integer-unknown",
        "not-cached",
        "cache-unknown",
        "use-missing",
        "use-wrong-node",
        "use-ambiguous",
        "unsupported-type",
        "estimated",
    ] {
        let mut plan = lookup_plan();
        match case {
            "accurate" => {
                crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                    plan.root.children[0].est_rows = 10_000.0;
                    plan.root.children[0].facts_mut().access_rows.as_mut().unwrap().estimated_per_execution =
                        Some(10_000.0);
                });
            }
            "same" => {
                let parameter = &mut plan.facts_mut().parameter_context.as_mut().unwrap().parameters[0];
                parameter.comparison = Comparison::SameRepresentation;
                parameter.integer_values_equal = Some(true);
            }
            "integer-equal" => {
                plan.facts_mut().parameter_context.as_mut().unwrap().parameters[0].integer_values_equal = Some(true)
            }
            "integer-unknown" => {
                plan.facts_mut().parameter_context.as_mut().unwrap().parameters[0].integer_values_equal = None
            }
            "not-cached" => plan.facts_mut().parameter_context.as_mut().unwrap().retrieved_from_cache = Some(false),
            "cache-unknown" => plan.facts_mut().parameter_context.as_mut().unwrap().retrieved_from_cache = None,
            "use-missing" => plan.facts_mut().parameter_context.as_mut().unwrap().uses.clear(),
            "use-wrong-node" => plan.facts_mut().parameter_context.as_mut().unwrap().uses[0].node_id = 99,
            "use-ambiguous" => {
                let context = plan.facts_mut().parameter_context.as_mut().unwrap();
                context.issues.push(PlanParameterIssue::AmbiguousUse);
                context.uses.clear();
            }
            "unsupported-type" => {
                let parameter = &mut plan.facts_mut().parameter_context.as_mut().unwrap().parameters[0];
                parameter.data_type = None;
                parameter.integer_values_equal = None;
            }
            "estimated" => crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.kind = PlanKind::Estimated),
            _ => unreachable!(),
        }
        assert_ordinary(&plan, case);
    }
}

#[test]
fn unknown_parameter_facts_cannot_gain_lookup_attribution_from_any_engine_identity() {
    for engine in culprit_portable_roster::builtin_roster().engines().map(|engine| engine.id()) {
        let mut plan = lookup_plan();
        plan.facts_mut().parameter_context.as_mut().unwrap().parameters[0].integer_values_equal = None;
        if engine != ids::MSSQL {
            let mut foreign = plan.portable().clone();
            foreign.engine = engine;
            assert_eq!(Plan::new(foreign).unwrap_err().message, t!("collection.invalid_source"));
            continue;
        }
        assert_ordinary(&plan, "unverified values");
        plan.facts_mut().parameter_context = None;
        assert_ordinary(&plan, "no parameter context");
    }
}

#[test]
fn an_ancestor_needs_its_own_exact_serial_population_before_lookup_attribution() {
    let mut plan = lookup_plan();
    let mut parent = measured(3, "Stream Aggregate", NodeKind::Aggregate, 1.0, 1.0, 1.0);
    parent.facts_mut().parallel_operator = Some(false);
    parent.facts_mut().serial_execution_count = Some("1".into());
    parent.children.push(plan.root.clone());
    crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.root = parent);
    assert_eq!(lookup_insight(&plan).verify, t!("insight.parameter_lookup.verify"));
    for case in ["missing", "repeated", "parallel", "row-goal"] {
        let mut changed = plan.clone();
        match case {
            "missing" => crate::plan_boundary::fixture::edit(&mut changed, |changed| {
                changed.root.facts_mut().serial_execution_count = None
            }),
            "repeated" => {
                crate::plan_boundary::fixture::edit(&mut changed, |changed| {
                    changed.root.act_executions = Some(2.0);
                    changed.root.facts_mut().serial_execution_count = Some("2".into());
                });
            }
            "parallel" => crate::plan_boundary::fixture::edit(&mut changed, |changed| {
                changed.root.facts_mut().parallel_operator = Some(true)
            }),
            "row-goal" => crate::plan_boundary::fixture::edit(&mut changed, |changed| {
                changed.root.facts_mut().estimated_rows_without_goal = Some(10.0)
            }),
            _ => unreachable!(),
        }
        assert_ordinary(&changed, case);
    }
}

#[test]
fn missing_parallel_or_contradictory_native_populations_cannot_lend_parameter_advice() {
    for case in [
        "seek-executions",
        "join-executions",
        "lookup-executions",
        "lookup-output",
        "join-output",
        "seek-access",
        "seek-output",
        "logical-reads-missing",
        "logical-reads-small",
        "logical-reads-fraction",
        "parallel",
        "planned-parallel",
        "planned-unknown",
        "row-goal",
    ] {
        let mut plan = lookup_plan();
        match case {
            "seek-executions" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[0].facts_mut().serial_execution_count = None
            }),
            "join-executions" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.facts_mut().serial_execution_count = None
            }),
            "lookup-executions" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[1].facts_mut().serial_execution_count = Some("9999".into())
            }),
            "lookup-output" => {
                crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.root.children[1].act_rows = Some(9999.0))
            }
            "join-output" => crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.root.act_rows = Some(9999.0)),
            "seek-access" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[0].facts_mut().access_rows.as_mut().unwrap().actual_total = Some(20_000.0)
            }),
            "seek-output" => {
                crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.root.children[0].act_rows = None)
            }
            "logical-reads-missing" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[1].runtime.as_mut().unwrap().logical_reads = None
            }),
            "logical-reads-small" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[1].runtime.as_mut().unwrap().logical_reads = Some(1.0)
            }),
            "logical-reads-fraction" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[1].runtime.as_mut().unwrap().logical_reads = Some(30_000.5)
            }),
            "parallel" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[1].facts_mut().parallel_threads = Some(2)
            }),
            "planned-parallel" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[0].facts_mut().parallel_operator = Some(true)
            }),
            "planned-unknown" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[0].facts_mut().parallel_operator = None
            }),
            "row-goal" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.facts_mut().estimated_rows_without_goal = Some(20_000.0)
            }),
            _ => unreachable!(),
        }
        assert_ordinary(&plan, case);
    }
}

#[test]
fn ordinary_lookup_advice_cannot_name_an_unrelated_siblings_index() {
    let mut plan = lookup_plan();
    plan.facts_mut().parameter_context = None;
    crate::plan_boundary::fixture::edit(&mut plan, |plan| {
        plan.root.children[1].facts_mut().output_columns = Some(vec!["customer".into()]);
    });
    let original = lookup_insight(&plan);
    assert_eq!(original.nodes, vec![2, 1]);
    assert!(original.detail.to_string().contains("ix_customer"));
    for case in ["schema", "catalog", "alias", "unknown-relation", "unknown-index", "not-an-access"] {
        let mut changed = plan.clone();
        crate::plan_boundary::fixture::edit(&mut changed, |plan| {
            let input = &mut plan.root.children[0];
            match case {
                "schema" => input.names.relation = crate::plan_boundary::fixture::relation("archive.orders"),
                "catalog" => input.names.relation = crate::plan_boundary::fixture::relation("remote.dbo.orders"),
                "alias" => input.names.alias = Some(culprit_model::SqlIdent::new("different_reference").unwrap()),
                "unknown-relation" => input.names.relation = None,
                "unknown-index" => input.names.index = None,
                "not-an-access" => input.kind = NodeKind::Sort,
                _ => unreachable!(),
            }
        });
        let insight = lookup_insight(&changed);
        assert_eq!(insight.nodes, vec![2], "{case}");
        assert!(!insight.detail.to_string().contains("ix_customer"), "{case}");
        assert!(!insight.fix.to_string().contains("ix_customer"), "{case}");
    }
}

#[test]
fn another_relation_alias_scope_or_duplicate_node_cannot_supply_the_lookup_relationship() {
    for case in [
        "different-object",
        "different-alias",
        "missing-alias",
        "residual",
        "missing-lookup-key",
        "hash-join",
        "outer-join",
        "duplicate-node",
        "another-input",
        "other-ancestor",
    ] {
        let mut plan = lookup_plan();
        match case {
            "different-object" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[1].object = Some("archive.orders".into())
            }),
            "different-alias" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[1].facts_mut().table_alias = Some("other".into())
            }),
            "missing-alias" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[0].facts_mut().table_alias = None
            }),
            "residual" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children[1].predicate = Some("orders.active = 1".into())
            }),
            "missing-lookup-key" => {
                crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.root.children[1].seek_predicate = None)
            }
            "hash-join" => crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.root.op = "Hash Match".into()),
            "outer-join" => {
                crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.root.facts_mut().inner_join = Some(false))
            }
            "duplicate-node" => {
                let mut invalid = plan.portable().clone();
                invalid.root.children[1].id = 1;
                assert!(culprit_portable_roster::BuiltinPlan::new(invalid).is_err());
                continue;
            }
            "another-input" => crate::plan_boundary::fixture::edit(&mut plan, |plan| {
                plan.root.children.push(measured(3, "Table Scan", NodeKind::Scan, 1.0, 1.0, 1.0))
            }),
            "other-ancestor" => {
                let mut parent = measured(3, "Top", NodeKind::Other, 10_000.0, 10_000.0, 1.0);
                parent.facts_mut().parallel_operator = Some(false);
                parent.children.push(plan.root.clone());
                crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.root = parent);
            }
            _ => unreachable!(),
        }
        assert_ordinary(&plan, case);
    }
}

#[test]
fn original_parameter_lookup_evidence_survives_redaction_and_a_saved_plan_roundtrip() {
    let mut plan = lookup_plan();
    plan.facts_mut().compiled_parameters = Some("@customer=9264".into());
    let insights = registered_insights(&plan);
    crate::plan_boundary::fixture::edit(&mut plan, |plan| plan.insights = Some(insights));
    let original = lookup_insight(&plan);
    let redacted = crate::plan_boundary::redact_fixture(crate::fixture_admission::admit_plan(&plan));
    let restored: Plan = serde_json::from_value(serde_json::to_value(&redacted).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(lookup_insight(&restored)).unwrap(), serde_json::to_value(&original).unwrap());
    assert_eq!(restored.root.children[1].runtime.as_ref().unwrap().logical_reads, Some(30_000.0));
    assert_eq!(restored.facts().parameter_context.as_ref().unwrap().parameters[0].integer_values_equal, Some(false));
    assert!(!serde_json::to_string(&restored).unwrap().contains("9264"));
    // A missing later actor does not replace this original plan. Its retained observation remains interpretable.
    assert_eq!(lookup_insight(&restored).nodes, vec![2, 1, 0]);
}

fn parameterized_scan(predicate: &str) -> Plan {
    let mut scan_node = measured(4, "Clustered Index Scan", NodeKind::Scan, 50_000.0, 1.0, 1.0);
    scan_node.predicate = Some(predicate.into());
    scan_node.facts_mut().parallel_operator = Some(false);
    scan_node.facts_mut().serial_execution_count = Some("1".into());
    let mut rows = parameterized_seek().root.facts().access_rows.unwrap();
    rows.estimated_per_execution = Some(50_000.0);
    rows.actual_total = Some(50_000.0);
    scan_node.facts_mut().access_rows = Some(rows);
    let mut selective_scan = actual(ids::MSSQL, scan_node, 400.0);
    selective_scan.facts_mut().parameter_context = Some(PlanParameterContext {
        retrieved_from_cache: Some(true),
        parameters: vec![PlanParameter { integer_values_equal: Some(false), ..parameter("@customer") }],
        uses: vec![],
        issues: vec![PlanParameterIssue::UnsupportedUse],
    });
    selective_scan
}

#[test]
fn selective_scan_needs_the_parameter_token_not_a_literal_comment_or_qualified_column() {
    use culprit_mssql_portable::plan::{RetainedParameterMechanism, retained_parameter_mechanism};

    for predicate in ["[customer]=[@customer]", "[customer]=@customer"] {
        let plan = parameterized_scan(predicate);
        assert_eq!(
            retained_parameter_mechanism(crate::fixture_admission::admit_plan(&plan)),
            Some(RetainedParameterMechanism::CachedSelectiveScan { scan_nodes: [4].into() }),
            "{predicate}"
        );
    }

    for predicate in [
        "[customer]=N'@customer'",
        "[customer]=1 /* [@customer] */",
        "[customer]=[orders].[@customer]",
        "[customer]=[other @customer column]",
        "[customer]=@customeré",
        "[customer]=[@customer",
    ] {
        let plan = parameterized_scan(predicate);
        assert_eq!(retained_parameter_mechanism(crate::fixture_admission::admit_plan(&plan)), None, "{predicate}");
    }
}

#[test]
fn retained_parameter_mechanism_distinguishes_cached_lookup_underestimated_seek_selective_scan_and_healthy_controls() {
    use culprit_mssql_portable::plan::{RetainedParameterMechanism, retained_parameter_mechanism};

    let lookup = lookup_plan();
    assert_eq!(
        retained_parameter_mechanism(crate::fixture_admission::admit_plan(&lookup)),
        Some(RetainedParameterMechanism::CachedLookup { lookup_nodes: [2].into() })
    );

    let mut equal_int = lookup.clone();
    equal_int.facts_mut().parameter_context.as_mut().unwrap().parameters[0].integer_values_equal = Some(true);
    assert_eq!(retained_parameter_mechanism(crate::fixture_admission::admit_plan(&equal_int)), None);

    let seek = parameterized_seek();
    assert_eq!(
        retained_parameter_mechanism(crate::fixture_admission::admit_plan(&seek)),
        Some(RetainedParameterMechanism::UnderestimatedSeek { seek_nodes: [0].into() })
    );

    let mut healthy_seek = seek.clone();
    crate::plan_boundary::fixture::edit(&mut healthy_seek, |healthy_seek| {
        healthy_seek.root.est_rows = 10_000.0;
        healthy_seek.root.facts_mut().access_rows.as_mut().unwrap().estimated_per_execution = Some(10_000.0);
    });
    assert_eq!(retained_parameter_mechanism(crate::fixture_admission::admit_plan(&healthy_seek)), None);

    let selective_scan = parameterized_scan("[dbo].[orders].[customer]=[@customer]");
    assert_eq!(
        retained_parameter_mechanism(crate::fixture_admission::admit_plan(&selective_scan)),
        Some(RetainedParameterMechanism::CachedSelectiveScan { scan_nodes: [4].into() })
    );

    let roster = culprit_portable_roster::builtin_subset(&[ids::MSSQL]).unwrap();
    let view = culprit_portable_roster::PlanView::resolve(&selective_scan, &roster).unwrap();
    assert_eq!(
        retained_parameter_mechanism(view),
        Some(RetainedParameterMechanism::CachedSelectiveScan { scan_nodes: [4].into() })
    );
    let mut foreign = selective_scan.portable().clone();
    foreign.engine = ids::POSTGRES;
    assert!(Plan::new(foreign).is_err(), "foreign native execution evidence is refused before advice");
    for control in ["not-cached", "equal-int", "prefix-collision", "parallel", "row-goal", "estimated"] {
        let mut changed = selective_scan.clone();
        match control {
            "not-cached" => changed.facts_mut().parameter_context.as_mut().unwrap().retrieved_from_cache = Some(false),
            "equal-int" => {
                changed.facts_mut().parameter_context.as_mut().unwrap().parameters[0].integer_values_equal = Some(true)
            }
            "prefix-collision" => {
                crate::plan_boundary::fixture::edit(&mut changed, |changed| {
                    changed.root.predicate = Some("[dbo].[orders].[customer]=[@customer_extra]".into())
                });
            }
            "parallel" => crate::plan_boundary::fixture::edit(&mut changed, |changed| {
                changed.root.facts_mut().parallel_operator = Some(true)
            }),
            "row-goal" => crate::plan_boundary::fixture::edit(&mut changed, |changed| {
                changed.root.facts_mut().estimated_rows_without_goal = Some(50_000.0)
            }),
            "estimated" => {
                crate::plan_boundary::fixture::edit(&mut changed, |changed| changed.kind = PlanKind::Estimated)
            }
            _ => unreachable!(),
        }
        assert_eq!(retained_parameter_mechanism(crate::fixture_admission::admit_plan(&changed)), None, "{control}");
    }
}
