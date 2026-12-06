//! One cost-share explanation for plan views, brief findings, native exports and portable exports.
use std::collections::{HashMap, HashSet};

use culprit_model::plan::{Guess, PlanInsight, PlanNode, PortablePlan as Plan};
use culprit_model::{format, t};

use crate::insights::{CheapPlanRuns, PlanInput, PlanRunContext, PlanRunTimes, cheap_plan_runs_with_context};

/// Plan-wide cost-share state computed once per plan so views, exports and assessments avoid re-walking the tree per node.
pub(crate) struct PlanShares<'a> {
    input: PlanInput<'a>,
    weighed: bool,
    real_work: bool,
    uncosted: Vec<&'a PlanNode>,
    uncosted_ids: HashSet<u32>,
    states_shares: bool,
    cost_basis: f64,
    guessed: HashMap<u32, Guess>,
    has_runs_guess: bool,
}

impl<'a> PlanShares<'a> {
    pub(crate) fn new(input: PlanInput<'a>) -> Self {
        let plan = input.wire();
        let weighed = plan.weighed();
        let real_work = input.does_real_work();
        let uncosted = input.uncosted_steps();
        let uncosted_ids = uncosted.iter().map(|n| n.id).collect();
        let states_shares = weighed && real_work && uncosted.is_empty();
        let cost_basis = if weighed { plan.cost_basis() } else { 1.0 };
        let guesses = plan.guesses();
        let has_runs_guess = guesses.iter().any(|(_, guess)| *guess == Guess::Runs);
        let mut guessed = HashMap::with_capacity(guesses.len());
        for (id, guess) in guesses {
            guessed.entry(id).or_insert(guess);
        }
        Self { input, weighed, real_work, uncosted, uncosted_ids, states_shares, cost_basis, guessed, has_runs_guess }
    }

    pub(crate) fn weighed(&self) -> bool {
        self.weighed
    }

    pub(crate) fn real_work(&self) -> bool {
        self.real_work
    }

    pub(crate) fn states_shares(&self) -> bool {
        self.states_shares
    }

    pub(crate) fn cost_basis(&self) -> f64 {
        self.cost_basis
    }

    pub(crate) fn has_guess(&self) -> bool {
        !self.guessed.is_empty()
    }

    pub(crate) fn guess(&self, node: &PlanNode) -> Option<Guess> {
        self.guessed.get(&node.id).copied()
    }

    pub(crate) fn is_uncosted(&self, node_id: u32) -> bool {
        self.uncosted_ids.contains(&node_id)
    }

    pub(crate) fn share(&self, node: &PlanNode) -> Option<f64> {
        (self.states_shares && node.self_cost > 0.0 && !self.guessed.contains_key(&node.id))
            .then(|| (node.self_cost / self.cost_basis).clamp(0.0, 1.0))
    }

    pub(crate) fn stated_share(&self, insight: &PlanInsight) -> Option<f64> {
        let rests_on_guess = insight.nodes.iter().any(|id| self.guessed.contains_key(id));
        (!insight.fixed_weight && self.states_shares && !rests_on_guess).then_some(insight.impact)
    }

    pub(crate) fn top_costs(&self, limit: usize) -> Vec<(&'a PlanNode, f64)> {
        if !self.states_shares {
            return Vec::new();
        }
        let mut list: Vec<(&'a PlanNode, f64)> =
            self.input.wire().nodes().into_iter().filter_map(|n| Some((n, self.share(n)?))).collect();
        list.sort_by(|a, b| b.1.total_cmp(&a.1));
        list.into_iter().filter(|(_, s)| *s >= 0.01).take(limit).collect()
    }

    pub(crate) fn reasons<'b>(&'b self, runs: Option<&'b PlanRunContext>) -> ShareReasons<'a, 'b> {
        ShareReasons::new(self, runs)
    }

    pub(crate) fn note(&self, runs: Option<&PlanRunContext>) -> Option<String> {
        self.reasons(runs).note()
    }
}

/// Precomputed plan-level explanations for withheld cost shares so per-operator rendering stays linear in node count.
pub(crate) struct ShareReasons<'a, 'b> {
    shares: &'b PlanShares<'a>,
    uncosted_reason: Option<String>,
    cheap_reason: Option<String>,
    cheap_whole_read: bool,
}

impl<'a, 'b> ShareReasons<'a, 'b> {
    pub(crate) fn new(shares: &'b PlanShares<'a>, runs: Option<&PlanRunContext>) -> Self {
        let uncosted_reason = (shares.weighed && !shares.uncosted.is_empty()).then(|| {
            let steps: Vec<String> = shares.uncosted.iter().map(|n| step_name(n)).collect();
            t!("view.plan_shares.uncosted_steps", n = steps.len(), steps = format::list(&steps))
        });
        let mut cheap_whole_read = false;
        let cheap_reason = if shares.weighed && shares.uncosted.is_empty() && !shares.real_work {
            let (reason, whole_read) = cheap_plan_reason_and_whole_read(shares.input, shares.has_guess(), runs);
            cheap_whole_read = whole_read;
            Some(reason)
        } else {
            None
        };
        Self { shares, uncosted_reason, cheap_reason, cheap_whole_read }
    }

    pub(crate) fn no_share_reason(&self, node: &PlanNode) -> Option<String> {
        if !self.shares.weighed || self.shares.share(node).is_some() {
            return None;
        }
        if let Some(reason) = &self.uncosted_reason {
            return Some(reason.clone());
        }
        match self.shares.guess(node) {
            Some(Guess::Rows) => return Some(t!("view.plan_shares.guessed_rows")),
            Some(Guess::Runs) => return Some(t!("view.plan_shares.guessed_runs")),
            None => {}
        }
        if let Some(reason) = &self.cheap_reason {
            return Some(reason.clone());
        }
        Some(t!("view.plan_shares.uncosted_step", step = step_name(node)))
    }

    pub(crate) fn node_reasons(&self, node: &PlanNode) -> (Option<String>, Option<String>) {
        let why = self.no_share_reason(node);
        let finding = why.as_ref().map(|why| {
            if self.cheap_whole_read && node.reads_table_whole() {
                whole_read_reason(self.shares.input.wire(), node)
            } else {
                why.clone()
            }
        });
        (why, finding)
    }

    pub(crate) fn note(&self) -> Option<String> {
        if !self.shares.weighed {
            return None;
        }
        if let Some(reason) = &self.uncosted_reason {
            return Some(reason.clone());
        }
        if let Some(reason) = &self.cheap_reason {
            return Some(reason.clone());
        }
        if !self.shares.has_guess() {
            return None;
        }
        Some(if self.shares.has_runs_guess {
            t!("view.plan_shares.guess_note_repeated")
        } else {
            t!("view.plan_shares.guess_note")
        })
    }
}

/// Explain an operator's missing share using the admitted plan and any capture-matched run context.
pub fn no_share_reason_in(view: PlanInput<'_>, node: &PlanNode, runs: Option<&PlanRunContext>) -> Option<String> {
    let node = view.wire().nodes().into_iter().find(|&owned| std::ptr::eq(owned, node))?;
    PlanShares::new(view).reasons(runs).no_share_reason(node)
}

/// Explain a finding's missing share using the admitted plan and any capture-matched run context.
pub fn finding_no_share_reason_in(
    view: PlanInput<'_>,
    node: &PlanNode,
    runs: Option<&PlanRunContext>,
) -> Option<String> {
    let node = view.wire().nodes().into_iter().find(|&owned| std::ptr::eq(owned, node))?;
    PlanShares::new(view).reasons(runs).node_reasons(node).1
}

/// "…too small for a share…, but `Seq Scan` reads all 3.9K rows of public.apps on every run."
#[doc(hidden)]
pub fn whole_read_reason(plan: &Plan, scan: &PlanNode) -> String {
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

/// Explain why the admitted plan withholds shares of its cost.
pub fn shares_note_in(view: PlanInput<'_>, runs: Option<&PlanRunContext>) -> Option<String> {
    PlanShares::new(view).note(runs)
}

/// Word the selected step using its already associated run context.
pub fn workload_finding_no_share_reason_in(
    source: PlanInput<'_>,
    runs: &PlanRunContext,
    node_id: u32,
    redact: bool,
) -> Option<String> {
    let redacted = redact.then(|| crate::redact::portable(source));
    let view = redacted.as_ref().map_or(source, |plan| PlanInput::for_policy(plan, source.policy()));
    let node = view.wire().nodes().into_iter().find(|node| node.id == node_id)?;
    PlanShares::new(view).reasons(Some(runs)).node_reasons(node).1
}

#[doc(hidden)]
pub fn cheap_plan_reason(input: PlanInput<'_>, runs: Option<&PlanRunContext>) -> String {
    cheap_plan_reason_and_whole_read(input, input.wire().has_guess(), runs).0
}

fn cheap_plan_reason_and_whole_read(
    input: PlanInput<'_>,
    has_guess: bool,
    runs: Option<&PlanRunContext>,
) -> (String, bool) {
    let plan = input.wire();
    if input.estimated_work_threshold().is_none() {
        return (t!("view.plan_shares.uncalibrated"), false);
    }
    // Whether the plan is cheap rests on its total, and a guess anywhere is in the total.
    if has_guess {
        return (t!("view.plan_shares.guessed_costs"), false);
    }
    let cheap_runs = cheap_plan_runs_with_context(input, runs);
    let misestimated = matches!(cheap_runs, CheapPlanRuns::MoreRows { .. } | CheapPlanRuns::MoreReads { .. });
    let reason = match cheap_runs {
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
    };
    (reason, !misestimated)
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
