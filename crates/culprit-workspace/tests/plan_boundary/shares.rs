//! Exact inherited English and native-branch controls. These are pure presentation fixtures, not native admission.

use culprit_model::{EngineId, ReadUnit, plan::NodeKind};
use culprit_plans::export::shares::{cheap_plan_reason, whole_read_reason};
use culprit_plans::export::{no_share_reason_in as no_share_reason_for, shares_note_in as shares_note_for};
use culprit_plans::insights::{PlanRunContext, PlanRunTimes};
use culprit_portable_roster::{BuiltinPlan as Plan, engine_ids as ids};

fn plan(engine: EngineId, cost: f64) -> Plan {
    let mut plan = crate::fixture_admission::parse_plan_fixture(
        r#"[{"Plan":{"Node Type":"Index Scan","Relation Name":"items","Plan Rows":1,"Total Cost":1}}]"#,
    )
    .unwrap();
    super::edit(&mut plan, |plan| {
        plan.engine = engine;
    });
    super::edit(&mut plan, |plan| {
        plan.total_cost = cost;
    });
    super::edit(&mut plan, |plan| {
        plan.root.subtree_cost = cost;
    });
    super::edit(&mut plan, |plan| {
        plan.root.self_cost = cost;
    });
    super::edit(&mut plan, |plan| {
        plan.root.kind = NodeKind::Seek;
    });
    super::edit(&mut plan, |plan| {
        plan.root.op = "Index Seek".into();
    });
    super::edit(&mut plan, |plan| {
        plan.root.table_rows = None;
    });
    super::edit(&mut plan, |plan| {
        plan.root.est_rows = 1.0;
    });
    super::edit(&mut plan, |plan| {
        plan.root.est_executions = 1.0;
    });
    plan
}
fn runs() -> PlanRunContext {
    PlanRunContext {
        reads_per_execution: Some(1.0),
        rows_handled_per_execution: Some(1.0),
        times: Some(PlanRunTimes { mean_time_ms: 1.0, executions: 1.0, total_time_ms: 1.0, max_time_ms: None }),
        writes_rows: false,
        read_unit: ReadUnit::Pages,
    }
}

/// Every number that an output calculates from a plan, step by step.
fn numbers(plan: &Plan) -> Vec<String> {
    use culprit_plans::view::{StepShare, hottest_step_in};
    let input = super::portable_input(plan);
    let times = culprit_model::plan::self_times(plan);
    let mut numbers: Vec<_> = plan
        .nodes()
        .iter()
        .map(|node| {
            let own_ms = times.as_ref().and_then(|times| times.get(&node.id));
            let rows = (node.stated_rows_total(), node.stated_rows_for_runs());
            let (share, off) = (input.step_share(node), node.misestimate());
            format!("{} {:?}: own time {own_ms:?}, share {share:?}, rows {rows:?}, off by {off:?}", node.id, node.kind)
        })
        .collect();
    numbers.push(match hottest_step_in(input) {
        Some((node, StepShare::MeasuredTime { share, own_ms })) => format!("slowest: {} {own_ms} {share}", node.id),
        Some((node, StepShare::EstimatedCost(share))) => format!("most expensive: {} {share}", node.id),
        None => "no step stands out".into(),
    });
    numbers.push(format!("{:?}", shares_note_for(input, None)));
    numbers
}

/// The plan in the record that an output prints for a reader who may not see statements.
fn masked(plan: &Plan) -> Plan {
    let view = crate::fixture_admission::admit_plan(plan);
    let policy = culprit_model::disclosure::SqlDisclosure::redacted(view.policy());
    let mut record = culprit_workspace::presentation::records::plan(view, &Default::default(), policy).unwrap();
    record.as_object_mut().unwrap().remove("actual");
    serde_json::from_value(record).unwrap()
}

#[test]
fn a_plan_keeps_its_numbers_when_its_values_are_hidden() {
    let samples: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/plan-samples.json")).unwrap();
    let samples = samples.as_array().unwrap().iter().flat_map(|group| group["plans"].as_array().unwrap());
    let samples = samples.map(|plan| serde_json::from_value::<Plan>(plan.clone()).unwrap());
    let files = crate::fuzz::plan_corpus();
    let files = files.iter().filter_map(|text| crate::fixture_admission::parse_plan_fixture(text).ok());
    let mut engines = std::collections::BTreeSet::new();
    let mut wrong = Vec::new();
    for plan in samples.chain(files) {
        engines.insert(plan.engine_id().to_string());
        let original = numbers(&plan);
        let masked = masked(&plan);
        assert!(masked.facts().constants_redacted, "a reader has to know that values are hidden");
        let differ = original.iter().zip(numbers(&masked)).filter(|(original, masked)| *original != masked);
        wrong.extend(differ.map(|(original, masked)| format!("{}: {original}\n  masked: {masked}", plan.engine_id())));
    }
    assert_eq!(engines.len(), 6, "{engines:?}");
    assert!(wrong.is_empty(), "{} numbers changed:\n{}", wrong.len(), wrong.join("\n"));
}

fn slow_query(runs_count: f64, total: f64, mean: f64, maximum: Option<f64>) -> PlanRunContext {
    let mut runs = runs();
    runs.times =
        Some(PlanRunTimes { mean_time_ms: mean, executions: runs_count, total_time_ms: total, max_time_ms: maximum });
    runs
}

#[test]
fn uncosted_native_steps_keep_singular_plural_and_detail_wording() {
    culprit_model::i18n::scope("en", || {
        let mut plan = plan(ids::MYSQL, 2000.0);
        let mut sort = plan.root.clone();
        sort.id = 1;
        sort.kind = NodeKind::Sort;
        sort.op = "Sort".into();
        sort.detail = Some("using `filesort`".into());
        sort.self_cost = 0.0;
        sort.subtree_cost = 0.0;
        super::edit(&mut plan, |plan| plan.root.children.push(sort));
        assert_eq!(
            no_share_reason_for(super::portable_input(&plan), &plan.root, None).unwrap(),
            "`Sort` (using filesort) has no cost of its own in the plan, so no share is given."
        );
        let mut aggregate = plan.root.children[0].clone();
        aggregate.id = 2;
        aggregate.kind = NodeKind::Aggregate;
        aggregate.op = "Aggregate".into();
        aggregate.detail = None;
        super::edit(&mut plan, |plan| plan.root.children.push(aggregate));
        assert_eq!(
            shares_note_for(super::portable_input(&plan), None).unwrap(),
            "`Sort` (using filesort) and `Aggregate` have no cost of their own in the plan, so no share is given."
        );
    });
}

#[test]
fn native_guess_rows_and_repeated_inner_runs_keep_distinct_explanations() {
    culprit_model::i18n::scope("en", || {
        let mut plan = plan(ids::MSSQL, 1.0);
        super::edit(&mut plan, |plan| {
            plan.root.facts_mut().selectivity_guess = Some("captured default estimate".into())
        });
        assert_eq!(
            no_share_reason_for(super::portable_input(&plan), &plan.root, None).unwrap(),
            "The rows it works on rest on the planner's default guess for a parameter, not on the table's statistics, so no share is given."
        );
        assert_eq!(
            shares_note_for(super::portable_input(&plan), None).unwrap(),
            "No share is given for a step whose rows rest on the planner's default guess for a parameter, nor for the steps above it."
        );
        let mut outer = plan.root.clone();
        outer.id = 1;
        let mut inner = plan.root.clone();
        inner.id = 2;
        inner.facts_mut().selectivity_guess = None;
        super::edit(&mut plan, |plan| {
            plan.root.facts_mut().selectivity_guess = None;
            plan.root.op = "Nested Loops".into();
            plan.root.kind = NodeKind::Join;
            plan.root.children = vec![outer, inner];
        });
        assert_eq!(
            no_share_reason_for(super::portable_input(&plan), &plan.root.children[1], None).unwrap(),
            "It runs once for each row of a step whose rows rest on the planner's default guess for a parameter, so how often it runs is that guess, and no share is given."
        );
        assert_eq!(
            shares_note_for(super::portable_input(&plan), None).unwrap(),
            "No share is given for a step whose rows rest on the planner's default guess for a parameter, nor for the steps above it or run once for each of its rows."
        );
    });
}

#[test]
fn whole_read_grammar_uses_native_count_without_turning_rounded_decimals_or_compact_counts_into_one_row() {
    culprit_model::i18n::scope("en", || {
        let mut plan = plan(ids::POSTGRES, 1.0);
        super::edit(&mut plan, |plan| {
            plan.root.op = "Seq Scan".into();
            plan.root.kind = NodeKind::Scan;
            plan.root.object = Some("public.items".into());
        });
        for (native, wording) in
            [(1.0, "1 row"), (2.0, "2 rows"), (0.96, "1.0 rows"), (1.04, "1.0 rows"), (1000.0, "1.0K rows")]
        {
            super::edit(&mut plan, |plan| plan.root.table_rows = Some(native));
            assert_eq!(
                whole_read_reason(&plan, &plan.root),
                format!(
                    "Its estimated cost (1.00) is too small for a share of it to say where the time goes, but `Seq Scan` reads all {wording} of public.items on every run."
                )
            );
        }
        super::edit(&mut plan, |plan| plan.root.table_rows = None);
        assert_eq!(
            whole_read_reason(&plan, &plan.root),
            "Its estimated cost (1.00) is too small for a share of it to say where the time goes, but `Seq Scan` reads all of public.items on every run."
        );
        super::edit(&mut plan, |plan| plan.root.object = None);
        assert_eq!(
            whole_read_reason(&plan, &plan.root),
            "Its estimated cost (1.00) is too small for a share of it to say where the time goes, but `Seq Scan` reads all of its table on every run."
        );
        super::edit(&mut plan, |plan| plan.root.table_rows = Some(1.0));
        assert_eq!(
            whole_read_reason(&plan, &plan.root),
            "Its estimated cost (1.00) is too small for a share of it to say where the time goes, but `Seq Scan` reads all 1 row of its table on every run."
        );
    });
}

#[test]
fn row_misestimates_keep_returned_and_changed_rows_distinct_including_fractional_estimates() {
    culprit_model::i18n::scope("en", || {
        let mut plan = plan(ids::MSSQL, 0.01);
        let mut query = runs();
        query.rows_handled_per_execution = Some(50000.0);
        assert_eq!(
            cheap_plan_reason(super::portable_input(&plan), Some(&query)),
            "Its costs rest on an estimate of 1 row a run, and its runs return far more (50K rows a run), so no share of them is put on one step."
        );
        query.writes_rows = true;
        super::edit(&mut plan, |plan| plan.root.est_rows = 1.04);
        assert_eq!(
            cheap_plan_reason(super::portable_input(&plan), Some(&query)),
            "Its costs rest on an estimate of 1.0 rows a run, and its runs change far more (50K rows a run), so no share of them is put on one step."
        );
    });
}

#[test]
fn slow_completed_runs_keep_one_two_outlier_and_average_sentences_and_native_maximum_clamp() {
    culprit_model::i18n::scope("en", || {
        let plan = plan(ids::MSSQL, 0.01);
        for (query, timing) in [
            (slow_query(1.0, 1500.0, 1500.0, None), "its one run took 1.5 s"),
            (slow_query(2.0, 3000.0, 1500.0, Some(2500.0)), "its runs took 2.5 s and 500 ms"),
            (slow_query(2.0, 3000.0, 1500.0, Some(1500.0)), "its runs averaged 1.5 s"),
            (
                slow_query(5.0, 10000.0, 2000.0, Some(6000.0)),
                "its 5 runs took 10.0 s in all, with the slowest taking 6.0 s",
            ),
            (slow_query(20.0, 30000.0, 1500.0, Some(29000.0)), "its runs averaged 1.5 s"),
            (slow_query(2.0, 3000.0, 1500.0, Some(10000.0)), "its runs took 3.0 s and 0 ms"),
        ] {
            assert_eq!(
                cheap_plan_reason(super::portable_input(&plan), Some(&query)),
                format!(
                    "The plan is estimated to be cheap, yet {timing}: the time isn't in what it costs, so no share of its cost is put on one step."
                )
            );
        }
    });
}

#[test]
fn unknown_calibration_no_own_cost_and_missing_counts_never_create_a_cost_share() {
    culprit_model::i18n::scope("en", || {
        let unknown = plan(ids::YUGABYTE, 1.0);
        assert_eq!(
            shares_note_for(super::portable_input(&unknown), None).unwrap(),
            "The optimizer's cost scale has no calibrated work threshold here, so this estimate establishes neither a cheap run nor a share of statement time. Compare measured operator work and elapsed time."
        );
        let mut measured = plan(ids::MSSQL, 1.0);
        let mut step = measured.root.clone();
        step.self_cost = 0.0;
        step.id = 1;
        step.op = "Compute Scalar".into();
        super::edit(&mut measured, |measured| measured.root.children.push(step));
        assert_eq!(
            no_share_reason_for(super::portable_input(&measured), &measured.root.children[0], None).unwrap(),
            "`Compute Scalar` has no cost of its own in the plan, so no share is given."
        );
        let cheap = plan(ids::MSSQL, 0.01);
        assert_eq!(
            shares_note_for(super::portable_input(&cheap), None).unwrap(),
            "The plan as a whole is cheap, so no share of its cost is put on one step."
        );
        let mut unweighed = cheap;
        super::edit(&mut unweighed, |unweighed| {
            unweighed.total_cost = 0.0;
            unweighed.root.self_cost = 0.0;
            unweighed.root.subtree_cost = 0.0;
        });
        assert!(shares_note_for(super::portable_input(&unweighed), None).is_none());
    });
}

mod languages;
