//! One cost-share explanation for plan views, brief findings, native exports and portable exports.
#[cfg(feature = "telemetry")]
use culprit_core::QueryStat;
use culprit_core::{Plan, PlanNode, engines::PlanView, format, t};

use crate::insights::{CheapPlanRuns, PlanInput, PlanRunContext, PlanRunTimes, WorkloadPlan, cheap_plan_runs_in};

/// Standalone portable variant of `no_share_reason` without workload counters.
pub fn no_share_reason_standalone(plan: &Plan, node: &PlanNode) -> Option<String> {
    no_share_reason_with(plan, node, None)
}

/// Why a plan that weighs its steps states no share of its cost for step `node` (`Plan::step_share`), as a sentence to
/// follow the step's name; `None` where it states one, or on a plan without costs (which has no shares to explain).
#[cfg(feature = "telemetry")]
pub fn no_share_reason(plan: &Plan, node: &PlanNode, q: Option<&QueryStat>) -> Option<String> {
    let runs = q.map(|query| PlanRunContext::from_query(plan, query));
    no_share_reason_with(plan, node, runs.as_ref())
}

pub fn no_share_reason_with(plan: &Plan, node: &PlanNode, runs: Option<&PlanRunContext>) -> Option<String> {
    no_share_reason_for(PlanInput::Saved(plan), node, runs)
}

/// Explain an operator's missing share using the admitted plan and any capture-matched run context.
///
/// ```compile_fail,E0308
/// # fn example(plan: &culprit_core::Plan) {
/// use culprit_plans::{export::no_share_reason_in, insights::PlanInput};
/// no_share_reason_in(PlanInput::Saved(plan), &plan.root, None);
/// # }
/// ```
pub fn no_share_reason_in(view: PlanView<'_>, node: &PlanNode, runs: Option<&WorkloadPlan<'_>>) -> Option<String> {
    let node = view.wire().nodes().into_iter().find(|&owned| std::ptr::eq(owned, node))?;
    let runs = matched_context(view, runs).ok()?;
    no_share_reason_for(PlanInput::Resolved(view), node, runs)
}

pub(crate) fn no_share_reason_for(
    input: PlanInput<'_>,
    node: &PlanNode,
    runs: Option<&PlanRunContext>,
) -> Option<String> {
    let plan = input.wire();
    if !plan.weighed() || input.step_share(node).is_some() {
        return None;
    }
    let uncosted = input.uncosted_steps();
    if !uncosted.is_empty() {
        let steps: Vec<String> = uncosted.iter().map(|n| step_name(n)).collect();
        return Some(t!("view.plan_shares.uncosted_steps", n = steps.len(), steps = format::list(&steps)));
    }
    match plan.guess(node) {
        Some(culprit_core::Guess::Rows) => return Some(t!("view.plan_shares.guessed_rows")),
        Some(culprit_core::Guess::Runs) => return Some(t!("view.plan_shares.guessed_runs")),
        None => {}
    }
    if !input.does_real_work() {
        return Some(cheap_plan_reason(input, runs));
    }
    Some(t!("view.plan_shares.uncosted_step", step = step_name(node)))
}

/// Standalone portable variant of `finding_no_share_reason` without workload counters.
pub fn finding_no_share_reason_standalone(plan: &Plan, node: &PlanNode) -> Option<String> {
    finding_no_share_reason_with(plan, node, None)
}

/// Why a finding's step states no share ([`finding_step_share`]): [`no_share_reason`], except that a step the finding
/// is about which reads its table whole on a cheap plan is said as that read, whatever the table's size.
#[cfg(feature = "telemetry")]
pub fn finding_no_share_reason(plan: &Plan, node: &PlanNode, q: Option<&QueryStat>) -> Option<String> {
    let runs = q.map(|query| PlanRunContext::from_query(plan, query));
    finding_no_share_reason_with(plan, node, runs.as_ref())
}

pub fn finding_no_share_reason_with(plan: &Plan, node: &PlanNode, runs: Option<&PlanRunContext>) -> Option<String> {
    finding_no_share_reason_for(PlanInput::Saved(plan), node, runs)
}

/// Explain a finding's missing share using the admitted plan and any capture-matched run context.
///
/// ```compile_fail,E0308
/// # fn example(plan: &culprit_core::Plan) {
/// use culprit_plans::{export::finding_no_share_reason_in, insights::PlanInput};
/// finding_no_share_reason_in(PlanInput::Saved(plan), &plan.root, None);
/// # }
/// ```
pub fn finding_no_share_reason_in(
    view: PlanView<'_>,
    node: &PlanNode,
    runs: Option<&WorkloadPlan<'_>>,
) -> Option<String> {
    let node = view.wire().nodes().into_iter().find(|&owned| std::ptr::eq(owned, node))?;
    let runs = matched_context(view, runs).ok()?;
    finding_no_share_reason_for(PlanInput::Resolved(view), node, runs)
}

pub(crate) fn finding_no_share_reason_for(
    input: PlanInput<'_>,
    node: &PlanNode,
    runs: Option<&PlanRunContext>,
) -> Option<String> {
    let plan = input.wire();
    let why = no_share_reason_for(input, node, runs)?;
    let cheap = input.uncosted_steps().is_empty()
        && !plan.has_guess()
        && !input.does_real_work()
        && input.estimated_work_threshold().is_some();
    let misestimated =
        matches!(cheap_plan_runs_in(input, runs), CheapPlanRuns::MoreRows { .. } | CheapPlanRuns::MoreReads { .. });
    Some(if cheap && !misestimated && node.reads_table_whole() { whole_read_reason(plan, node) } else { why })
}

/// "…too small for a share…, but `Seq Scan` reads all 3.9K rows of public.apps on every run."
fn whole_read_reason(plan: &Plan, scan: &PlanNode) -> String {
    let cost = cost_text(plan.total_cost.max(plan.root.subtree_cost));
    let table = if scan.object.is_some() { "named" } else { "unidentified" };
    let object = scan.object.as_deref().unwrap_or_default();
    match scan.table_rows.filter(|rows| *rows > 0.0) {
        Some(rows) => t!(
            "view.plan_shares.whole_rows",
            cost = cost,
            operator = &scan.op,
            table = table,
            object = object,
            n = rows,
            count = format::count(rows)
        ),
        None => t!(
            "view.plan_shares.whole_unmeasured_rows",
            cost = cost,
            operator = &scan.op,
            table = table,
            object = object
        ),
    }
}

/// Standalone portable variant of `shares_note` without workload counters.
pub fn shares_note_standalone(plan: &Plan) -> Option<String> {
    shares_note_with(plan, None)
}

/// Why no step of a plan that weighs its steps shows a share of its cost, said once under the plan wherever its steps
/// are listed.
#[cfg(feature = "telemetry")]
pub fn shares_note(plan: &Plan, q: Option<&QueryStat>) -> Option<String> {
    let runs = q.map(|query| PlanRunContext::from_query(plan, query));
    shares_note_with(plan, runs.as_ref())
}

pub fn shares_note_with(plan: &Plan, runs: Option<&PlanRunContext>) -> Option<String> {
    shares_note_for(PlanInput::Saved(plan), runs)
}

/// Explain why the admitted plan withholds shares of its cost.
///
/// ```compile_fail,E0308
/// # fn example(plan: &culprit_core::Plan) {
/// use culprit_plans::{export::shares_note_in, insights::PlanInput};
/// shares_note_in(PlanInput::Saved(plan), None);
/// # }
/// ```
pub fn shares_note_in(view: PlanView<'_>, runs: Option<&WorkloadPlan<'_>>) -> Option<String> {
    let runs = matched_context(view, runs).ok()?;
    shares_note_for(PlanInput::Resolved(view), runs)
}

fn matched_context<'a>(
    view: PlanView<'_>,
    runs: Option<&'a WorkloadPlan<'_>>,
) -> Result<Option<&'a PlanRunContext>, ()> {
    runs.map(|runs| runs.matches(view).then(|| runs.context()).ok_or(())).transpose()
}

/// Word a finding's step from the selected workload row, optionally through its redacted plan.
pub fn workload_finding_no_share_reason_in(runs: &WorkloadPlan<'_>, node_id: u32, redact: bool) -> Option<String> {
    let source = runs.view();
    let redacted = redact.then(|| crate::redact_plan_in(source));
    let view = match &redacted {
        Some(plan) => PlanView::open(plan, source.policy()).ok()?,
        None => source,
    };
    let node = view.wire().nodes().into_iter().find(|node| node.id == node_id)?;
    finding_no_share_reason_for(PlanInput::Resolved(view), node, Some(runs.context()))
}

pub(crate) fn shares_note_for(input: PlanInput<'_>, runs: Option<&PlanRunContext>) -> Option<String> {
    let plan = input.wire();
    if !plan.weighed() {
        return None;
    }
    if !input.uncosted_steps().is_empty() {
        return no_share_reason_for(input, &plan.root, runs);
    }
    if !input.does_real_work() {
        return Some(cheap_plan_reason(input, runs));
    }
    let guesses = plan.guesses();
    if guesses.is_empty() {
        return None;
    }
    Some(if guesses.iter().any(|(_, guess)| *guess == culprit_core::Guess::Runs) {
        t!("view.plan_shares.guess_note_repeated")
    } else {
        t!("view.plan_shares.guess_note")
    })
}

fn cheap_plan_reason(input: PlanInput<'_>, runs: Option<&PlanRunContext>) -> String {
    let plan = input.wire();
    if input.estimated_work_threshold().is_none() {
        return t!("view.plan_shares.uncalibrated");
    }
    // Whether the plan is cheap rests on its total, and a guess anywhere is in the total.
    if plan.has_guess() {
        return t!("view.plan_shares.guessed_costs");
    }
    match cheap_plan_runs_in(input, runs) {
        CheapPlanRuns::MoreRows { expected, rows: actual } => t!(
            "view.plan_shares.more_rows",
            expected_n = expected,
            expected = format::count(expected),
            action = if runs.is_some_and(|runs| runs.writes_rows) { "write" } else { "read" },
            actual_n = actual,
            actual = format::count(actual)
        ),
        CheapPlanRuns::MoreReads { reads } => t!(
            "view.plan_shares.more_reads",
            n = reads.round(),
            reads = format::count(reads.round()),
            unit = runs.expect("measured reads have a run context").read_unit_for_message()
        ),
        CheapPlanRuns::ScansTable(id) => match plan.nodes().into_iter().find(|node| node.id == id) {
            Some(scan) => whole_read_reason(plan, scan),
            None => {
                t!("view.plan_shares.whole_missing_step", cost = cost_text(plan.total_cost.max(plan.root.subtree_cost)))
            }
        },
        CheapPlanRuns::Slow(ms) => slow_plan_reason(runs.and_then(|runs| runs.times.as_ref()), ms),
        CheapPlanRuns::Cheap | CheapPlanRuns::Unmeasured | CheapPlanRuns::NotCheap => t!("view.plan_shares.cheap"),
    }
}

fn slow_plan_reason(times: Option<&PlanRunTimes>, mean: f64) -> String {
    let average = || t!("view.plan_shares.slow_average", duration = format::duration(mean));
    let Some(&PlanRunTimes { executions: runs, total_time_ms: total, max_time_ms: max, .. }) = times else {
        return average();
    };
    if runs == 1.0 {
        return t!("view.plan_shares.slow_one", duration = format::duration(total));
    }
    if let Some(max) = max.filter(|_| total > 0.0).map(|maximum| maximum.clamp(0.0, total)) {
        if runs == 2.0 && max >= (total - max) * 2.0 {
            return t!(
                "view.plan_shares.slow_two",
                slowest = format::duration(max),
                other = format::duration(total - max)
            );
        }
        if runs <= 10.0 && max >= mean * 2.0 {
            return t!(
                "view.plan_shares.slow_outlier",
                n = runs,
                runs = format::count(runs),
                total = format::duration(total),
                slowest = format::duration(max)
            );
        }
    }
    average()
}

/// A plan's estimated cost as the engine writes it: whole units from 10, else three significant digits (SQL Server's
/// point lookups cost hundredths).
fn cost_text(cost: f64) -> String {
    if cost >= 10.0 {
        format::digits(format!("{cost:.0}"))
    } else {
        let digits = (2 - cost.max(1e-9).log10().floor() as i32).clamp(0, 6) as usize;
        format::digits(format!("{cost:.digits$}"))
    }
}

/// "`Sort` (using filesort)": a step and what it does.
fn step_name(node: &PlanNode) -> String {
    match node.detail.as_deref() {
        Some(detail) => format!("`{}` ({})", node.op, detail.replace('`', "")),
        None => format!("`{}`", node.op),
    }
}

#[cfg(test)]
mod tests;
