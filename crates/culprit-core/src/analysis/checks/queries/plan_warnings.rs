//! Bind admitted plans and their native warning evidence to the portable warning diagnosis.

use super::{Capability, Category, CheckInfo, Finding, PlanWarning, check_query_plan, query_handle_of, t};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan, plan_warnings::NativeNotice};
use culprit_checks::plan_warnings::{PlanWarningsDiagnosis, WarningEvidence, WarningRead};

const ID: &str = "plan-warnings";

pub fn plan_warnings_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.plan_warnings.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.query_plans_or_regression),
        requires: vec![Capability::QueryPlans],
        description: t!("check.plan_warnings.info.description"),
    }
}

check!(
    PlanWarningsCheck: plan_warnings_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::CapturedPlans)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &culprit_model::SnapshotBase) -> PlanWarningsDiagnosis {
    let mut readings = Vec::new();
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let snapshot = source.wire();
    let read_unit = source.engine().spec().statement_metrics().reads;
    for position in crate::analysis::portable::application_query_positions(source) {
        let query = &snapshot.queries()[position];
        let Some(input) = check_query_plan(query, Some(plans)) else {
            continue;
        };
        let view = input.admitted_view();
        let owner = source.roster().require(&view.id()).expect("the plan already has its admitted owner");
        let native_spec = crate::native_spec(owner);
        let plan = input.wire();
        let nodes = plan.nodes();
        let insights = crate::analysis::plan_presentation::insights_in(input)
            .map_or_else(|_| Vec::new(), |insights| insights.items);
        let native = if owner == source.engine() {
            native_spec.check_plan_warnings(
                input.portable(),
                query,
                &insights,
                &base.fields().statistics,
                &base.fields().tables,
            )
        } else {
            Default::default()
        };
        let culprit_check_kit::plan_warnings::NativeWarnings { conversion, statistics, feedback } = native;
        if let Some((step, native)) = conversion {
            readings.push(WarningRead { position, step, evidence: WarningEvidence::Native(NativeNotice::new(native)) });
        }
        for warning in [PlanWarning::Spill, PlanWarning::NoJoinPredicate, PlanWarning::MissingStatistics] {
            let step = nodes.iter().find(|node| node.warnings.contains(&warning)).map(|node| node.id);
            if step.is_none() && !plan.warnings.contains(&warning) {
                continue;
            }
            let evidence = match warning {
                PlanWarning::Spill => WarningEvidence::spill(
                    culprit_plans::insights::spills_are_minor(plan),
                    step.and_then(|step| {
                        insights
                            .iter()
                            .find(|insight| {
                                insight.rule == culprit_model::PortablePlanRule::Spill.id()
                                    && insight.nodes.contains(&step)
                            })
                            .cloned()
                    }),
                    feedback.clone(),
                ),
                PlanWarning::NoJoinPredicate => WarningEvidence::Join {
                    cheap: crate::analysis::plan_runs::runs_cheaply_in(input, query, read_unit),
                },
                PlanWarning::MissingStatistics => {
                    statistics.clone().map_or(WarningEvidence::MissingStatistics, |native| {
                        WarningEvidence::Native(NativeNotice::new(native))
                    })
                }
                _ => unreachable!("only declared warnings are projected"),
            };
            readings.push(WarningRead { position, step, evidence });
        }
    }
    PlanWarningsDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), readings),
        query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
mod spill_tests;
