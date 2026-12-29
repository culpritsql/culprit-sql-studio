//! Compare two plans for the same statement: which steps changed, where the cost moved, which estimates shifted.
//! Pure, so it works on two Query Store plans, a plan before and after an index, or the same query in two environments.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::plan_compare::{PlanName, Scenario, scenarios};
use crate::{PlanScope, insights::PlanInput};
use culprit_model::format::{self, digits};
use culprit_model::i18n::{Message, ReportText, record};
use culprit_model::plan::{NativePlanFacts, PlanWire};
use culprit_model::plan::{NodeKind, PlanNode, PlanWarning, PortablePlan as Plan};
use culprit_model::{EngineId, EngineOwners, PlanPolicy, t};

/// A cost-share move smaller than this (10 points of the plan's cost) is noise.
const SHARE_SHIFT: f64 = 0.10;
/// Row counts must differ by this factor, and the larger must reach `ROWS_MIN`, to be worth a line.
const ROWS_FACTOR: f64 = 10.0;
const ROWS_MIN: f64 = 100.0;
/// Total cost or time must differ by this factor before plan B counts as better or worse.
const COST_RATIO: f64 = 1.25;
/// Actual times must differ by this factor and the slower must reach this many milliseconds.
const TIME_FACTOR: f64 = 2.0;
const TIME_MIN_MS: f64 = 10.0;
/// Structural changes touching less than this share of either plan's cost don't make the headlines.
const HEADLINE_WEIGHT: f64 = 0.02;
const MAX_HEADLINES: usize = 3;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ChangeKind {
    /// The same table is read a different way (Index Seek → Index Scan, another index).
    Access,
    /// The same step uses a different operator (Nested Loops → Hash Match).
    Operator,
    /// A step only plan B has.
    Added,
    /// A step only plan A has.
    Removed,
    /// The step's share of the plan's cost, or its actual time, moved a lot.
    Cost,
    /// Estimated or actual rows changed by an order of magnitude.
    Rows,
    /// A plan warning appeared or went away.
    Warning,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PlanChange {
    pub kind: ChangeKind,
    /// Node id in plan A, when the change involves a node there.
    pub a: Option<u32>,
    /// Node id in plan B, when the change involves a node there.
    pub b: Option<u32>,
    pub title: String,
    pub detail: Option<String>,
    /// How much this matters: roughly the share of plan cost involved, with changed data access ranked above other
    /// structural changes. Changes are sorted by it.
    pub weight: f64,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct NodeMatch {
    pub a: u32,
    pub b: u32,
}

/// Operators that do the same thing in both plans: the same step on the same table and index, connected to each other.
/// Diagrams tint each region alike on both sides, the way SSMS highlights similar operations.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PlanRegion {
    pub a: Vec<u32>,
    pub b: Vec<u32>,
}

/// Plan structure, measured timings and known optimizer costs. Missing costs are `None`; matching engine cost
/// scales (`comparable`) do not establish that either plan recorded a cost. `matches` pairs corresponding operators,
/// `regions` groups identical parts, and `scenarios` explains conditions that may account for structural differences.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct PlanDiff {
    // One to three plain-language sentences, most important first.
    pub headlines: Vec<String>,
    pub cost_a: Option<f64>,
    pub cost_b: Option<f64>,
    // `cost_b / cost_a` when both plans come from the same engine and have a cost.
    pub cost_ratio: Option<f64>,
    // Both root operators' actual time, when both plans were executed.
    pub time_a_ms: Option<f64>,
    pub time_b_ms: Option<f64>,
    // `None` when neither times nor costs can be compared.
    pub verdict: Option<PlanDiffVerdict>,
    // Costs are only comparable within one engine.
    pub comparable: bool,
    // Every operator matched with the same operator, object and index.
    pub same_shape: bool,
    pub changes: Vec<PlanChange>,
    // Operators that correspond across the two plans.
    pub matches: Vec<NodeMatch>,
    pub only_a: Vec<u32>,
    pub only_b: Vec<u32>,
    pub warnings_added: Vec<PlanWarning>,
    pub warnings_removed: Vec<PlanWarning>,
    // Identical parts of the two plans, largest first.
    pub regions: Vec<PlanRegion>,
    // Conditions that differ between the plans (estimator, parameter values, statistics, memory, parallelism), each in
    // plain language: why the optimizer may have chosen differently.
    pub scenarios: Vec<Scenario>,
}

/// Whether plan B is better or worse than plan A, decided once for the headline, every view and every export. What both
/// plans measured decides. Their estimated costs decide only when one of them wasn't run.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PlanDiffVerdict {
    pub outcome: PlanDiffOutcome,
    /// Actual times decided, not estimated costs.
    pub by_time: bool,
    /// How many times better or worse, 1 or more.
    pub factor: f64,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PlanDiffOutcome {
    Worse,
    Better,
    Same,
}

impl PlanDiffVerdict {
    fn new(times: Option<(f64, f64)>, cost_ratio: Option<f64>) -> Option<Self> {
        let measured = times.filter(|(a, b)| *a > 0.0 && *b > 0.0).map(|(a, b)| b / a);
        let change = measured.or(cost_ratio)?;
        let factor = ratio(1.0, change);
        let outcome = match change {
            _ if factor < COST_RATIO => PlanDiffOutcome::Same,
            change if change > 1.0 => PlanDiffOutcome::Worse,
            _ => PlanDiffOutcome::Better,
        };
        Some(Self { outcome, by_time: measured.is_some(), factor })
    }
}

pub(crate) fn redacted_diff(
    a: PlanInput<'_>,
    name_a: &str,
    b: PlanInput<'_>,
    name_b: &str,
    catalogs: crate::plan_compare::ScenarioCatalogs<'_>,
) -> PlanDiff {
    compare(
        &crate::redact::portable(a),
        &PlanName::supplied(name_a),
        &crate::redact::portable(b),
        &PlanName::supplied(name_b),
        catalogs,
        [a, b],
    )
}

pub(crate) fn diff_for_admitted_pair(
    a: PlanInput<'_>,
    name_a: &str,
    b: PlanInput<'_>,
    name_b: &str,
    catalogs: crate::plan_compare::ScenarioCatalogs<'_>,
) -> PlanDiff {
    compare(a.wire(), &PlanName::supplied(name_a), b.wire(), &PlanName::supplied(name_b), catalogs, [a, b])
}

fn compare(
    a: &Plan,
    name_a: &PlanName<'_>,
    b: &Plan,
    name_b: &PlanName<'_>,
    catalogs: crate::plan_compare::ScenarioCatalogs<'_>,
    sources: [PlanInput<'_>; 2],
) -> PlanDiff {
    let policies = sources.map(PlanInput::policy);
    let fa = Flat::new(a);
    let fb = Flat::new(b);
    let mut m = Matching { a: vec![None; fa.nodes.len()], b: vec![None; fb.nodes.len()] };
    match_anchors(&fa, &fb, &mut m);
    match_bottom_up(&fa, &fb, &mut m, true);
    match_bottom_up(&fa, &fb, &mut m, false);
    match_top_down(&fa, &fb, &mut m);

    let comparable = a.engine == b.engine;
    let comparable_costs = comparable && !a.facts().estimated_cost_unavailable && !b.facts().estimated_cost_unavailable;
    let [ga, gb] = [policies[0].grammar(), policies[1].grammar()];
    let mut changes = Vec::new();
    let mut same_shape = true;
    for (i, j) in m.a.iter().enumerate().filter_map(|(i, j)| j.map(|j| (i, j))) {
        let (na, nb) = (fa.nodes[i], fb.nodes[j]);
        let (sa, sb) = (fa.share(na), fb.share(nb));
        let reshaped = na.op != nb.op || !same_name(na.names.index.as_ref(), nb.names.index.as_ref());
        if reshaped {
            same_shape = false;
            changes.push(reshape_change(na, nb, sa, sb, comparable_costs, ga, gb));
        } else if comparable_costs && (sb - sa).abs() >= SHARE_SHIFT {
            changes.push(PlanChange {
                kind: ChangeKind::Cost,
                a: Some(na.id),
                b: Some(nb.id),
                title: t!(
                    "core.plan_diff.change.cost_share",
                    step = label_for(nb, gb),
                    before = format::percent(sa),
                    after = format::percent(sb)
                ),
                detail: None,
                weight: (sb - sa).abs(),
            });
        }
        if let (Some(ta), Some(tb)) = (na.act_time_ms, nb.act_time_ms)
            && ta.max(tb) >= TIME_MIN_MS
            && ratio(ta, tb) >= TIME_FACTOR
            && !reshaped
        {
            changes.push(PlanChange {
                kind: ChangeKind::Cost,
                a: Some(na.id),
                b: Some(nb.id),
                title: t!(
                    "core.plan_diff.change.time",
                    step = label_for(nb, gb),
                    before = format::duration(ta),
                    after = format::duration(tb)
                ),
                detail: Some(t!("core.plan_diff.change.time_detail")),
                weight: (fa.time_share(na) - fb.time_share(nb)).abs().max(0.05),
            });
        }
        if !reshaped || has_relation(na) {
            rows_change(&mut changes, na, nb, sa.max(sb), gb);
        }
        for w in nb.warnings.iter().filter(|w| !na.warnings.contains(w)) {
            changes.push(warning_change(*w, Some(na.id), Some(nb.id), nb, true, sb, gb));
        }
        for w in na.warnings.iter().filter(|w| !nb.warnings.contains(w)) {
            changes.push(warning_change(*w, Some(na.id), Some(nb.id), nb, false, sa, gb));
        }
    }

    let only_a: Vec<usize> = (0..fa.nodes.len()).filter(|i| m.a[*i].is_none()).collect();
    let only_b: Vec<usize> = (0..fb.nodes.len()).filter(|j| m.b[*j].is_none()).collect();
    same_shape &= only_a.is_empty() && only_b.is_empty();
    // A whole new branch is one change: report its top operator and count the rest.
    for &i in only_a.iter().filter(|&&i| fa.parent[i].is_none_or(|p| m.a[p].is_some())) {
        changes.push(presence_change(ChangeKind::Removed, &fa, i, &m.a, ga));
    }
    for &j in only_b.iter().filter(|&&j| fb.parent[j].is_none_or(|p| m.b[p].is_some())) {
        changes.push(presence_change(ChangeKind::Added, &fb, j, &m.b, gb));
    }

    let warnings_a = all_warnings(a);
    let warnings_b = all_warnings(b);
    let warnings_added: Vec<PlanWarning> = warnings_b.iter().filter(|w| !warnings_a.contains(w)).copied().collect();
    let warnings_removed: Vec<PlanWarning> = warnings_a.iter().filter(|w| !warnings_b.contains(w)).copied().collect();
    for w in b.warnings.iter().filter(|w| !a.warnings.contains(w)) {
        changes.push(plan_warning_change(*w, true));
    }
    for w in a.warnings.iter().filter(|w| !b.warnings.contains(w)) {
        changes.push(plan_warning_change(*w, false));
    }
    changes.sort_by(|x, y| y.weight.total_cmp(&x.weight).then(rank(x.kind).cmp(&rank(y.kind))));

    let cost_ratio =
        (comparable_costs && a.total_cost > 0.0 && b.total_cost > 0.0).then(|| b.total_cost / a.total_cost);
    let (time_a_ms, time_b_ms) = (a.root.act_time_ms, b.root.act_time_ms);
    let mut diff = PlanDiff {
        headlines: Vec::new(),
        cost_a: (!a.facts().estimated_cost_unavailable).then_some(a.total_cost),
        cost_b: (!b.facts().estimated_cost_unavailable).then_some(b.total_cost),
        cost_ratio,
        time_a_ms,
        time_b_ms,
        verdict: PlanDiffVerdict::new(time_a_ms.zip(time_b_ms), cost_ratio),
        comparable,
        same_shape,
        changes,
        matches: m
            .a
            .iter()
            .enumerate()
            .filter_map(|(i, j)| j.map(|j| NodeMatch { a: fa.nodes[i].id, b: fb.nodes[j].id }))
            .collect(),
        only_a: only_a.iter().map(|&i| fa.nodes[i].id).collect(),
        only_b: only_b.iter().map(|&j| fb.nodes[j].id).collect(),
        warnings_added,
        warnings_removed,
        regions: regions(&fa, &fb, &m),
        scenarios: Vec::new(),
    };
    diff.headlines = headlines(&diff, &fa, &fb, [name_a, name_b], policies);
    diff.scenarios = scenarios(a, b, &diff, name_a, name_b, catalogs, sources);
    diff
}

/// What operator shares are measured against. Usually the plan's cost, but under a Postgres `Limit` the children's
/// costs assume they run to completion, so their self costs add up to more than the root's early-stop cost.
pub fn plan_cost_basis(plan: &Plan) -> f64 {
    plan.cost_basis()
}

/// Connected groups of matched operators that are identical on both sides (same operator, table and index), where a
/// child joins its parent's group when the parents are matched to each other too.
fn regions(fa: &Flat, fb: &Flat, m: &Matching) -> Vec<PlanRegion> {
    let identical = |i: usize| {
        m.a[i].is_some_and(|j| {
            same_step(fa.nodes[i], fb.nodes[j])
                && same_name(fa.nodes[i].names.index.as_ref(), fb.nodes[j].names.index.as_ref())
        })
    };
    let mut group: Vec<Option<usize>> = vec![None; fa.nodes.len()];
    let mut out: Vec<PlanRegion> = Vec::new();
    // Pre-order: a parent is grouped before its children.
    for i in 0..fa.nodes.len() {
        if !identical(i) {
            continue;
        }
        let Some(j) = m.a[i] else {
            continue;
        };
        let joined = fa.parent[i].and_then(|p| {
            let same_parents = identical(p) && fb.parent[j].is_some_and(|q| m.a[p] == Some(q));
            if same_parents { group[p] } else { None }
        });
        let g = joined.unwrap_or_else(|| {
            out.push(PlanRegion { a: Vec::new(), b: Vec::new() });
            out.len() - 1
        });
        group[i] = Some(g);
        out[g].a.push(fa.nodes[i].id);
        out[g].b.push(fb.nodes[j].id);
    }
    out.sort_by_key(|r| std::cmp::Reverse(r.a.len()));
    out
}

/// The plan as a pre-order list, so a node's descendants are the `size - 1` entries after it.
struct Flat<'a> {
    nodes: Vec<&'a PlanNode>,
    parent: Vec<Option<usize>>,
    children: Vec<Vec<usize>>,
    size: Vec<usize>,
    total: f64,
    total_time: f64,
}

impl<'a> Flat<'a> {
    fn new(plan: &'a Plan) -> Flat<'a> {
        let mut flat = Flat {
            nodes: Vec::new(),
            parent: Vec::new(),
            children: Vec::new(),
            size: Vec::new(),
            total: plan_cost_basis(plan),
            total_time: plan.root.act_time_ms.filter(|t| *t > 0.0).unwrap_or(1.0),
        };
        flat.push(&plan.root, None);
        flat
    }

    fn push(&mut self, node: &'a PlanNode, parent: Option<usize>) -> usize {
        let index = self.nodes.len();
        self.nodes.push(node);
        self.parent.push(parent);
        self.children.push(Vec::new());
        self.size.push(1);
        for child in &node.children {
            let c = self.push(child, Some(index));
            self.children[index].push(c);
            self.size[index] += self.size[c];
        }
        index
    }

    fn share(&self, node: &PlanNode) -> f64 {
        node.self_cost / self.total
    }

    /// The operator and the unmatched operators under it: a branch only one plan has.
    fn branch(&self, index: usize, matched: &[Option<usize>]) -> Vec<usize> {
        (index..index + self.size[index]).filter(|d| matched[*d].is_none()).collect()
    }

    /// [`Flat::branch`] of the operator with `id`, where `only` lists the operators only this plan has.
    fn branch_of(&self, id: u32, only: &[u32]) -> Vec<usize> {
        let Some(start) = self.nodes.iter().position(|n| n.id == id) else { return Vec::new() };
        (start..start + self.size[start]).filter(|d| only.contains(&self.nodes[*d].id)).collect()
    }

    /// The share of the plan's cost a branch carries.
    fn branch_share(&self, branch: &[usize]) -> f64 {
        branch.iter().map(|d| self.nodes[*d].self_cost).sum::<f64>() / self.total
    }

    fn time_share(&self, node: &PlanNode) -> f64 {
        node.act_time_ms.unwrap_or(0.0) / self.total_time
    }

    fn position(&self, index: usize) -> f64 {
        index as f64 / self.nodes.len().max(1) as f64
    }
}

struct Matching {
    a: Vec<Option<usize>>,
    b: Vec<Option<usize>>,
}

impl Matching {
    fn pair(&mut self, i: usize, j: usize) {
        self.a[i] = Some(j);
        self.b[j] = Some(i);
    }
}

/// Data access is the backbone of a plan: pair the operators that read the same table first.
fn match_anchors(fa: &Flat, fb: &Flat, m: &mut Matching) {
    let mut candidates = Vec::new();
    for (i, na) in fa.nodes.iter().enumerate() {
        let Some(oa) = na.names.relation.as_ref() else { continue };
        for (j, nb) in fb.nodes.iter().enumerate() {
            let Some(ob) = nb.names.relation.as_ref() else { continue };
            if !same_object(oa, ob) {
                continue;
            }
            let mut score = 0.0;
            if same_name(na.names.index.as_ref(), nb.names.index.as_ref()) {
                score += 4.0;
            }
            if na.op == nb.op {
                score += 2.0;
            }
            if na.kind == nb.kind {
                score += 1.0;
            }
            score -= (fa.position(i) - fb.position(j)).abs();
            candidates.push((score, i, j));
        }
    }
    candidates.sort_by(|x, y| y.0.total_cmp(&x.0));
    for (_, i, j) in candidates {
        if m.a[i].is_none() && m.b[j].is_none() {
            m.pair(i, j);
        }
    }
}

/// An operator above matched operators corresponds to the operator above their counterparts (joins, sorts, aggregates).
/// The first pass only pairs identical operators, so a Sort can't take the Limit that belongs to the other Limit.
fn match_bottom_up(fa: &Flat, fb: &Flat, m: &mut Matching, same_op: bool) {
    for i in (0..fa.nodes.len()).rev() {
        if m.a[i].is_some() || fa.size[i] == 1 {
            continue;
        }
        let mut common: HashMap<usize, usize> = HashMap::new();
        for d in i + 1..i + fa.size[i] {
            let Some(e) = m.a[d] else { continue };
            let mut x = fb.parent[e];
            while let Some(up) = x {
                if m.b[up].is_none() {
                    *common.entry(up).or_default() += 1;
                }
                x = fb.parent[up];
            }
        }
        let na = fa.nodes[i];
        let best = common
            .into_iter()
            .filter(|(x, _)| !same_op || fb.nodes[*x].op == na.op)
            .map(|(x, shared)| {
                let dice = 2.0 * shared as f64 / ((fa.size[i] - 1) + (fb.size[x] - 1)).max(1) as f64;
                let nb = fb.nodes[x];
                let likeness =
                    f64::from(u8::from(na.op == nb.op)) * 0.2 + f64::from(u8::from(na.kind == nb.kind)) * 0.1;
                (dice + likeness, dice, shared, x)
            })
            .max_by(|x, y| x.0.total_cmp(&y.0).then(y.3.cmp(&x.3)));
        if let Some((_, dice, shared, x)) = best
            && (dice >= 0.4 || (shared >= 1 && na.op == fb.nodes[x].op))
        {
            m.pair(i, x);
        }
    }
}

/// What's left pairs up under matched parents: same operator first, then same kind, then a lone child on each side.
fn match_top_down(fa: &Flat, fb: &Flat, m: &mut Matching) {
    if m.a[0].is_none() && m.b[0].is_none() {
        m.pair(0, 0);
    }
    for i in 0..fa.nodes.len() {
        let Some(j) = m.a[i] else { continue };
        let open_a = |m: &Matching| fa.children[i].iter().copied().filter(|c| m.a[*c].is_none()).collect::<Vec<_>>();
        let open_b = |m: &Matching| fb.children[j].iter().copied().filter(|c| m.b[*c].is_none()).collect::<Vec<_>>();
        let rules: [PairRule; 2] = [same_step, same_kind];
        for rule in rules {
            for c in open_a(m) {
                if let Some(d) = open_b(m).into_iter().find(|d| rule(fa.nodes[c], fb.nodes[*d])) {
                    m.pair(c, d);
                }
            }
        }
        if let ([c], [d]) = (open_a(m).as_slice(), open_b(m).as_slice()) {
            m.pair(*c, *d);
        }
    }
}

type PairRule = fn(&PlanNode, &PlanNode) -> bool;

fn same_step(x: &PlanNode, y: &PlanNode) -> bool {
    x.op == y.op
        && match (x.names.relation.as_ref(), y.names.relation.as_ref()) {
            (Some(a), Some(b)) => same_object(a, b),
            (None, None) => true,
            _ => false,
        }
}

fn same_kind(x: &PlanNode, y: &PlanNode) -> bool {
    x.kind == y.kind && x.kind != NodeKind::Other
}

fn has_relation(node: &PlanNode) -> bool {
    node.names.relation.is_some() || node.object.is_some()
}

fn reshape_change(
    na: &PlanNode,
    nb: &PlanNode,
    sa: f64,
    sb: f64,
    comparable: bool,
    ga: &culprit_model::GrammarProfile,
    gb: &culprit_model::GrammarProfile,
) -> PlanChange {
    let access = has_relation(na) && has_relation(nb);
    let title = if access {
        t!("core.plan_diff.change.access", table = table_for(nb, gb), from = how_for(na, ga), to = how_for(nb, gb))
    } else {
        t!("core.plan_diff.change.operator", from = &na.op, to = &nb.op)
    };
    let detail = (comparable && sa.max(sb) >= 0.01)
        .then(|| t!("core.plan_diff.change.share_detail", a = format::percent(sa), b = format::percent(sb)));
    PlanChange {
        kind: if access { ChangeKind::Access } else { ChangeKind::Operator },
        a: Some(na.id),
        b: Some(nb.id),
        title,
        detail,
        weight: sa.max(sb) + if access { 0.35 } else { 0.2 },
    }
}

fn rows_change(
    changes: &mut Vec<PlanChange>,
    na: &PlanNode,
    nb: &PlanNode,
    share: f64,
    gb: &culprit_model::GrammarProfile,
) {
    let (ea, eb) = (na.est_rows_total(), nb.est_rows_total());
    if !na.facts().estimated_rows_unavailable
        && !nb.facts().estimated_rows_unavailable
        && ea.max(eb) >= ROWS_MIN
        && ratio(ea, eb) >= ROWS_FACTOR
    {
        changes.push(PlanChange {
            kind: ChangeKind::Rows,
            a: Some(na.id),
            b: Some(nb.id),
            title: t!(
                "core.plan_diff.change.estimated_rows",
                step = label_for(nb, gb),
                before = format::count(ea),
                after = format::count(eb)
            ),
            detail: None,
            weight: share * 0.5 + 0.01,
        });
    }
    if let (Some(ra), Some(rb)) = (na.act_rows, nb.act_rows)
        && ra.max(rb) >= ROWS_MIN
        && ratio(ra, rb) >= ROWS_FACTOR
    {
        changes.push(PlanChange {
            kind: ChangeKind::Rows,
            a: Some(na.id),
            b: Some(nb.id),
            title: t!(
                "core.plan_diff.change.actual_rows",
                step = label_for(nb, gb),
                before = format::count(ra),
                after = format::count(rb)
            ),
            detail: None,
            weight: share * 0.5 + 0.01,
        });
    }
}

fn warning_change(
    w: PlanWarning,
    a: Option<u32>,
    b: Option<u32>,
    node: &PlanNode,
    added: bool,
    share: f64,
    grammar: &culprit_model::GrammarProfile,
) -> PlanChange {
    PlanChange {
        kind: ChangeKind::Warning,
        a,
        b,
        title: if added {
            t!("core.plan_diff.change.warning", warning = w.label(), step = label_for(node, grammar))
        } else {
            t!("core.plan_diff.change.warning_gone", warning = w.phrase(), step = label_for(node, grammar))
        },
        detail: None,
        weight: share * 0.5 + if added { 0.03 } else { 0.015 },
    }
}

fn plan_warning_change(w: PlanWarning, added: bool) -> PlanChange {
    PlanChange {
        kind: ChangeKind::Warning,
        a: None,
        b: None,
        title: if added {
            t!("core.plan_diff.change.plan_warning", warning = w.label())
        } else {
            t!("core.plan_diff.change.plan_warning_gone", warning = w.phrase())
        },
        detail: None,
        weight: if added { 0.03 } else { 0.015 },
    }
}

fn presence_change(
    kind: ChangeKind,
    flat: &Flat,
    index: usize,
    matched: &[Option<usize>],
    grammar: &culprit_model::GrammarProfile,
) -> PlanChange {
    let node = flat.nodes[index];
    let branch = flat.branch(index, matched);
    let share = flat.branch_share(&branch);
    let steps = branch_words(flat, &branch, grammar);
    let (a, b, title) = match kind {
        ChangeKind::Removed => (Some(node.id), None, t!("core.plan_diff.change.only_in_a", steps = steps)),
        _ => (None, Some(node.id), t!("core.plan_diff.change.only_in_b", steps = steps)),
    };
    PlanChange {
        kind,
        a,
        b,
        title,
        detail: Some(t!("core.plan_diff.change.plan_share", share = format::percent(share))),
        weight: share + 0.05,
    }
}

/// The operators of a branch only one plan has: "Sort and Compute Scalar", or the first and how many are below it.
fn branch_words(flat: &Flat, branch: &[usize], grammar: &culprit_model::GrammarProfile) -> String {
    let names: Vec<String> = branch.iter().map(|d| label_for(flat.nodes[*d], grammar)).collect();
    if names.len() <= 3 {
        format::list(&names)
    } else {
        let below = names.len() - 1;
        t!("core.plan_diff.branch", first = &names[0], n = below, count = digits(below.to_string()))
    }
}

fn rank(kind: ChangeKind) -> u8 {
    match kind {
        ChangeKind::Access => 0,
        ChangeKind::Operator => 1,
        ChangeKind::Added => 2,
        ChangeKind::Removed => 3,
        ChangeKind::Cost => 4,
        ChangeKind::Warning => 5,
        ChangeKind::Rows => 6,
    }
}

fn headlines(
    diff: &PlanDiff,
    fa: &Flat,
    fb: &Flat,
    [name_a, name_b]: [&PlanName<'_>; 2],
    policies: [PlanPolicy; 2],
) -> Vec<String> {
    let [ga, gb] = [policies[0].grammar(), policies[1].grammar()];
    let mut out = Vec::new();
    if !diff.comparable {
        let [label_a, label_b] = policies.map(PlanPolicy::label);
        out.push(t!("core.plan_diff.headline.engines", a = label_a, b = label_b));
    }
    // Every other sentence opens with plan B's name.
    let plan = name_b.initial;
    let node_a = |id: Option<u32>| id.and_then(|id| fa.nodes.iter().find(|n| n.id == id).copied());
    let node_b = |id: Option<u32>| id.and_then(|id| fb.nodes.iter().find(|n| n.id == id).copied());
    let mut explained: Vec<String> = Vec::new();

    // The lead sentence says how much slower (or faster) B is and, when one change carries it, why.
    let lead = diff.changes.first().and_then(|c| {
        (c.weight >= HEADLINE_WEIGHT && matches!(c.kind, ChangeKind::Access | ChangeKind::Operator))
            .then(|| Some((c, node_a(c.a)?, node_b(c.b)?)))?
    });
    let mut used_lead = false;
    match (magnitude_of(diff), lead) {
        (Some(m), Some((change, x, y))) => {
            let because = if change.kind == ChangeKind::Access {
                explained.push(normalize(&table_key(x)));
                let [verb, other_verb] = verbs_for([(y, fb, gb), (x, fa, ga)]);
                if m.b_worse {
                    t!(
                        "core.plan_diff.because.access_worse",
                        verb = verb,
                        share = format::percent(fb.share(y)),
                        other = name_a,
                        other_verb = other_verb
                    )
                } else {
                    t!(
                        "core.plan_diff.because.access_better",
                        verb = verb,
                        other = name_a,
                        other_verb = other_verb,
                        share = format::percent(fa.share(x))
                    )
                }
            } else {
                t!("core.plan_diff.because.operator", op = &y.op, other = name_a, other_op = &x.op)
            };
            let key = match (m.by_time, m.b_worse) {
                (true, true) => culprit_model::catalog_key!("core.plan_diff.headline.took_longer_because"),
                (true, false) => culprit_model::catalog_key!("core.plan_diff.headline.took_less_time_because"),
                (false, true) => culprit_model::catalog_key!("core.plan_diff.headline.more_expensive_because"),
                (false, false) => culprit_model::catalog_key!("core.plan_diff.headline.cheaper_because"),
            };
            out.push(culprit_model::i18n::t(
                key,
                &[("plan", plan.into()), ("factor", m.factor.into()), ("because", because.into())],
            ));
            used_lead = true;
        }
        (Some(m), None) => {
            let key = match (m.by_time, m.b_worse) {
                (true, true) => culprit_model::catalog_key!("core.plan_diff.headline.took_longer_than"),
                (true, false) => culprit_model::catalog_key!("core.plan_diff.headline.took_less_time_than"),
                (false, true) => culprit_model::catalog_key!("core.plan_diff.headline.more_expensive_than"),
                (false, false) => culprit_model::catalog_key!("core.plan_diff.headline.cheaper_than"),
            };
            out.push(culprit_model::i18n::t(
                key,
                &[
                    ("plan", plan.into()),
                    ("factor", m.factor.into()),
                    ("other", name_a.into()),
                    ("before", m.before.into()),
                    ("after", m.after.into()),
                ],
            ));
        }
        _ => {}
    }

    for (index, change) in diff.changes.iter().enumerate().filter(|(_, c)| c.weight >= HEADLINE_WEIGHT) {
        if out.len() >= MAX_HEADLINES {
            break;
        }
        if used_lead && index == 0 {
            continue;
        }
        let sentence = match (change.kind, node_a(change.a), node_b(change.b)) {
            (ChangeKind::Access, Some(x), Some(y)) => {
                explained.push(normalize(&table_key(x)));
                let [verb, other_verb] = verbs_for([(y, fb, gb), (x, fa, ga)]);
                t!("core.plan_diff.headline.access", plan = plan, verb = verb, other = name_a, other_verb = other_verb)
            }
            (ChangeKind::Added | ChangeKind::Removed, x, y)
                if {
                    let (flat, node) = if change.kind == ChangeKind::Added { (fb, y) } else { (fa, x) };
                    let tables = node
                        .map(|n| {
                            branch_tables(
                                flat,
                                n.id,
                                if change.kind == ChangeKind::Added { &diff.only_b } else { &diff.only_a },
                            )
                        })
                        .unwrap_or_default();
                    !tables.is_empty() && tables.iter().all(|t| explained.contains(t))
                } =>
            {
                continue;
            }
            (ChangeKind::Operator, Some(x), Some(y)) if x.kind == NodeKind::Join || y.kind == NodeKind::Join => {
                t!("core.plan_diff.headline.join", plan = plan, op = &y.op, other = name_a, other_op = &x.op)
            }
            (ChangeKind::Operator, Some(x), Some(y)) => {
                t!("core.plan_diff.headline.operator", plan = plan, op = &y.op, other = name_a, other_op = &x.op)
            }
            (ChangeKind::Added, _, Some(y)) => {
                let branch = fb.branch_of(y.id, &diff.only_b);
                t!(
                    "core.plan_diff.headline.adds",
                    plan = plan,
                    initial = initial(&y.op),
                    steps = branch_words(fb, &branch, gb),
                    share = format::percent(fb.branch_share(&branch))
                )
            }
            (ChangeKind::Removed, Some(x), _) => {
                let steps = branch_words(fa, &fa.branch_of(x.id, &diff.only_a), ga);
                t!("core.plan_diff.headline.has_no", plan = plan, steps = steps, other = name_a)
            }
            _ => continue,
        };
        out.push(sentence);
    }
    if out.len() < MAX_HEADLINES && !diff.warnings_added.is_empty() {
        let names: Vec<String> = diff.warnings_added.iter().map(|w| w.phrase()).collect();
        out.push(t!(
            "core.plan_diff.headline.warnings",
            n = names.len(),
            plan = plan,
            other = name_a,
            warnings = format::list(&names)
        ));
    }
    if out.is_empty() || (out.len() == 1 && !diff.comparable) {
        out.push(if diff.same_shape {
            t!("core.plan_diff.headline.same_steps", plan = plan, other = name_a)
        } else {
            t!("core.plan_diff.headline.minor_steps", plan = plan, other = name_a)
        });
    }
    out
}

/// How much slower or faster B is: by actual time when both plans ran, else by estimated cost.
struct Magnitude {
    b_worse: bool,
    /// Measured by the plans' actual times, rather than their estimated costs.
    by_time: bool,
    /// "3.4×".
    factor: String,
    /// Plan A's and plan B's time ("12 ms") or cost ("0.600").
    before: String,
    after: String,
}

fn magnitude_of(diff: &PlanDiff) -> Option<Magnitude> {
    let PlanDiffVerdict { outcome, by_time, factor } = diff.verdict?;
    let b_worse = match outcome {
        PlanDiffOutcome::Worse => true,
        PlanDiffOutcome::Better => false,
        PlanDiffOutcome::Same => return None,
    };
    let (before, after) = if by_time {
        (format::duration(diff.time_a_ms?), format::duration(diff.time_b_ms?))
    } else {
        (cost(diff.cost_a?), cost(diff.cost_b?))
    };
    Some(Magnitude { b_worse, by_time, factor: times(factor), before, after })
}

/// How each of two operators reads its table. Where the phrases would be the same, as for PostgreSQL's Index Scan and
/// Index Only Scan of one index, each names its step instead.
fn verbs_for(reads: [(&PlanNode, &Flat, &culprit_model::GrammarProfile); 2]) -> [String; 2] {
    let verbs = reads.map(|(node, flat, grammar)| verb_for(node, &flat.nodes, grammar));
    if verbs[0] != verbs[1] {
        return verbs;
    }
    reads.map(|(node, _, grammar)| {
        t!("core.plan_diff.verb.uses_on", op = how_for(node, grammar), table = table_for(node, grammar))
    })
}

/// How an operator reads its table, as a verb phrase: "seeks ix_orders_customer", "scans orders". A lookup names the
/// seek on the same table that feeds it.
fn verb_for(node: &PlanNode, plan: &[&PlanNode], grammar: &culprit_model::GrammarProfile) -> String {
    let table = table_for(node, grammar);
    let fmt_index = |n: &PlanNode| {
        n.names
            .index
            .as_ref()
            .map(|idx| culprit_model::plan::format_plan_ident_for_grammar(idx.as_str(), grammar))
            .or_else(|| n.index.clone())
    };
    match node.kind {
        NodeKind::Seek => match fmt_index(node) {
            Some(index) => t!("core.plan_diff.verb.seeks", index = index),
            None => t!("core.plan_diff.verb.seeks_into", table = table),
        },
        NodeKind::Scan => t!("core.plan_diff.verb.scans", table = table),
        NodeKind::Lookup => {
            let feeder = plan.iter().find(|n| {
                n.kind == NodeKind::Seek
                    && n.names.index.is_some()
                    && n.names
                        .relation
                        .as_ref()
                        .zip(node.names.relation.as_ref())
                        .is_some_and(|(seek, lookup)| seek == lookup)
            });
            match feeder.and_then(|n| fmt_index(n)) {
                Some(index) => t!("core.plan_diff.verb.seeks_and_looks_up", index = index, table = table),
                None => t!("core.plan_diff.verb.looks_up", table = table),
            }
        }
        _ => t!("core.plan_diff.verb.uses_on", op = &node.op, table = table),
    }
}

/// Tables read inside a branch only one plan has (the operator with `id` and the unmatched operators under it).
fn branch_tables(flat: &Flat, id: u32, only: &[u32]) -> Vec<String> {
    let Some(start) = flat.nodes.iter().position(|n| n.id == id) else { return Vec::new() };
    (start..start + flat.size[start])
        .map(|d| flat.nodes[d])
        .filter(|n| only.contains(&n.id) && has_relation(n))
        .map(|n| normalize(&table_key(n)))
        .collect()
}

/// "Index Seek (ix_customers_email)" for the change list, where the table is already named.
fn how_for(node: &PlanNode, grammar: &culprit_model::GrammarProfile) -> String {
    let index = node
        .names
        .index
        .as_ref()
        .map(|idx| culprit_model::plan::format_plan_ident_for_grammar(idx.as_str(), grammar))
        .or_else(|| node.index.clone());
    match index {
        Some(index) => t!("core.plan_diff.step_index", op = &node.op, index = index),
        None => node.op.clone(),
    }
}

/// "Key Lookup on customers", "Sort".
fn label_for(node: &PlanNode, grammar: &culprit_model::GrammarProfile) -> String {
    if has_relation(node) {
        t!("core.plan_diff.step_on", op = &node.op, table = table_for(node, grammar))
    } else {
        node.op.clone()
    }
}

/// Raw relation key strictly for internal equality/grouping, never for display.
fn table_key(node: &PlanNode) -> String {
    node.names
        .relation
        .as_ref()
        .map_or_else(|| node.object.as_deref().unwrap_or("?").to_owned(), |target| target.relation.as_str().to_owned())
}

pub(crate) fn table_for(node: &PlanNode, grammar: &culprit_model::GrammarProfile) -> String {
    node.names.relation.as_ref().map_or_else(
        || node.object.as_deref().unwrap_or("?").to_owned(),
        |target| culprit_model::plan::format_plan_ident_for_grammar(target.relation.as_str(), grammar),
    )
}

fn all_warnings(plan: &Plan) -> Vec<PlanWarning> {
    let mut out = Vec::new();
    for w in plan.warnings.iter().chain(plan.nodes().iter().flat_map(|n| n.warnings.iter())) {
        if !out.contains(w) {
            out.push(*w);
        }
    }
    out
}

pub(crate) fn same_object(a: &culprit_model::PlanRelationName, b: &culprit_model::PlanRelationName) -> bool {
    // Comparison can pair the same table in two environments. Catalog lookup separately checks the actual database.
    a.relation.as_str().eq_ignore_ascii_case(b.relation.as_str())
        && a.schema.as_ref().zip(b.schema.as_ref()).is_none_or(|(a, b)| a.as_str().eq_ignore_ascii_case(b.as_str()))
}

fn same_name(a: Option<&culprit_model::SqlIdent>, b: Option<&culprit_model::SqlIdent>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.as_str().eq_ignore_ascii_case(b.as_str()),
        (None, None) => true,
        _ => false,
    }
}

fn normalize(name: &str) -> String {
    name.chars().filter(|c| !matches!(c, '[' | ']' | '"' | '`')).collect::<String>().to_lowercase()
}

pub(crate) fn ratio_with_floor(a: f64, b: f64, floor: f64) -> f64 {
    let (a, b) = (a.max(floor), b.max(floor));
    if a > b { a / b } else { b / a }
}

fn ratio(a: f64, b: f64) -> f64 {
    ratio_with_floor(a, b, 1e-9)
}

fn times(r: f64) -> String {
    let n = if r >= 10.0 { format::count(r.round()) } else { digits(format!("{r:.1}")) };
    t!("common.factor", n = n)
}

fn cost(value: f64) -> String {
    if value < 10.0 { digits(format!("{value:.3}")) } else { format::count(value) }
}

/// Whether an operator's name (`Index Spool`, `Sort`) starts with a vowel: English says "an" before it. Names are the
/// engine's, in English in every language; each language's message decides what, if anything, this changes.
fn initial(op: &str) -> &'static str {
    if op.chars().next().is_some_and(|c| "AEIOUaeiou".contains(c)) { "vowel" } else { "consonant" }
}

/// Summarize the primary access or operator change between two plans, humanizing generated primary-key names
/// through `a`'s dialect using `primary_key_label`.
pub fn what_differs_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    a: &PlanWire<F>,
    b: &PlanWire<F>,
    scope: PlanScope<'_, F, E>,
    primary_key_label: &str,
) -> culprit_model::error::Result<Option<ReportText>> {
    let [admitted_a, _] = scope.open_pair(a, b)?;
    let title = || -> culprit_model::error::Result<Option<String>> {
        let diff = crate::compare_in(
            (a, &t!("core.plan_diff.name.plan_a")),
            (b, &t!("core.plan_diff.name.plan_b")),
            crate::CompareCatalogs::default(),
            scope,
        )?;
        let first = |kind| diff.changes.iter().find(|change| change.kind == kind);
        Ok(first(ChangeKind::Access).or_else(|| first(ChangeKind::Operator)).map(|change| change.title.clone()))
    };
    let Some(plain) = title()? else { return Ok(None) };
    // The comparison writes plain text, so it is worded once more to learn the recipe.
    let (recorded, recording) = record(title);
    let recipe = recorded?.and_then(|recorded| recording.message(&recorded, &plain));
    let mut said = recipe.unwrap_or_else(|| Message::from(plain.as_str()));
    let dialect = admitted_a.policy().dialect();
    let words = plain.split(|letter: char| !(letter.is_alphanumeric() || letter == '_'));
    for generated in words.filter(|word| dialect.is_generated_primary_key_name(word)) {
        said.replace_text(generated, primary_key_label);
    }
    Ok(Some(said.into()))
}

#[cfg(test)]
#[ts_rs::writer]
#[test]
fn export_types() {
    let Some(directory) = std::env::var_os("TS_RS_EXPORT_DIR") else { return };
    let config = ts_rs::Config::new().with_out_dir(directory);
    <ChangeKind as ts_rs::TS>::export(&config).unwrap();
    <PlanChange as ts_rs::TS>::export(&config).unwrap();
    <NodeMatch as ts_rs::TS>::export(&config).unwrap();
    <PlanRegion as ts_rs::TS>::export(&config).unwrap();
    <PlanDiff as ts_rs::TS>::export(&config).unwrap();
    <PlanDiffOutcome as ts_rs::TS>::export(&config).unwrap();
    <PlanDiffVerdict as ts_rs::TS>::export(&config).unwrap();
}

#[cfg(test)]
#[test]
fn access_verbs_without_an_index_name_are_literal() {
    let fixture = |kind, op| {
        serde_json::from_value::<PlanNode>(serde_json::json!({
            "id": 0, "kind": kind, "op": op, "object": "orders",
            "est_rows": 1, "est_executions": 1, "subtree_cost": 1, "self_cost": 1,
            "warnings": [], "props": {}, "facts": culprit_model::plan::PlanNodeFacts::default(), "children": []
        }))
        .unwrap()
    };
    let grammar = crate::redact::test_double_quote_grammar();
    culprit_model::i18n::scope("en", || {
        assert_eq!(verb_for(&fixture(NodeKind::Seek, "Index Seek"), &[], grammar), "seeks into orders");
        assert_eq!(verb_for(&fixture(NodeKind::Lookup, "Key Lookup"), &[], grammar), "looks up rows in orders");
        assert_eq!(
            verb_for(&fixture(NodeKind::Other, "Bitmap Heap Scan"), &[], grammar),
            "uses Bitmap Heap Scan on orders"
        );
    });
}

/// The headline, the pill beside it and every export read this one answer.
#[cfg(test)]
#[test]
fn measured_times_decide_which_plan_is_better_and_costs_only_when_one_was_not_run() {
    let verdict = |outcome, by_time, factor| Some(PlanDiffVerdict { outcome, by_time, factor });
    let new = PlanDiffVerdict::new;
    assert_eq!(new(Some((10.0, 11.0)), Some(5.0)), verdict(PlanDiffOutcome::Same, true, 1.1), "costs can't overrule");
    assert_eq!(new(Some((10.0, 20.0)), Some(0.1)), verdict(PlanDiffOutcome::Worse, true, 2.0));
    assert_eq!(new(None, Some(1.25)), verdict(PlanDiffOutcome::Worse, false, 1.25));
    assert_eq!(new(None, Some(0.5)), verdict(PlanDiffOutcome::Better, false, 2.0));
    assert_eq!(new(Some((0.0, 20.0)), Some(4.0)), verdict(PlanDiffOutcome::Worse, false, 4.0), "0 ms measures nothing");
    assert_eq!(new(None, None), None);
}

/// Someone without access to the statements reads how the plans differ too, but no value that a name carries.
#[cfg(test)]
#[test]
fn what_differs_between_two_plans_can_be_shared() {
    use culprit_model::plan::{NoNativePlanFacts, PlanRegistration};
    static POLICY: std::sync::LazyLock<PlanPolicy> = std::sync::LazyLock::new(crate::redact::test_plan_policy);
    let step = |kind: &str, op: &str, object: Option<&str>, index: Option<&str>| {
        serde_json::json!({
            "id": 0, "kind": kind, "op": op, "object": object, "index": index,
            "est_rows": 1, "est_executions": 1, "subtree_cost": 1, "self_cost": 1,
            "warnings": [], "props": {}, "facts": culprit_model::plan::PlanNodeFacts::default(), "children": []
        })
    };
    let of = |root: serde_json::Value| -> PlanWire<NoNativePlanFacts> {
        let mut plan: Plan = serde_json::from_value(serde_json::json!({
            "engine": POLICY.id, "kind": "estimated", "statement": null, "total_cost": 1, "warnings": [], "props": {},
            "index_hints": [], "facts": culprit_model::plan::PlanFacts::default(), "root": root
        }))
        .unwrap();
        plan.engine = POLICY.id.clone();
        PlanWire::new(plan).unwrap()
    };
    let plan = |kind, op, object, index| of(step(kind, op, object, index));
    let registrations: [PlanRegistration<NoNativePlanFacts, EngineId>; 1] =
        [PlanRegistration { id: POLICY.id, policy: &POLICY, codecs: &[], deadlocks: &[], events: &[], hooks: None }];
    let scope = PlanScope { registrations: &registrations, admission: None };
    let differs = |a, b| what_differs_in(&a, &b, scope, "primary key").unwrap();
    let shared = |text: &ReportText| text.message().shared(POLICY.grammar).unwrap().render();

    let access = |op, index| plan("scan", op, Some("events"), Some(index));
    let said = differs(access("Scan", "PK__events__1"), access("Index Scan", "ix_events_day")).unwrap();
    assert_eq!(said.as_str(), "events: Scan (primary key) → Index Scan (ix_events_day)");
    assert_eq!(shared(&said), said.as_str());

    // A name that quotes a value never reaches the text, and an operator that nobody declared is called by its kind.
    let said = differs(access("Scan", "PK__events__1"), access("Index Scan", "of 'lost'")).unwrap();
    assert_eq!(said.as_str(), "events: Scan (primary key) → Index Scan");
    let said = differs(plan("join", "Join", None, None), plan("sort", "Sort by 'lost'", None, None)).unwrap();
    assert_eq!((said.as_str(), shared(&said).as_str()), ("Join → Sort", "Join → Sort"));
    assert!(differs(access("Index Scan", "a"), access("Index Scan", "a")).is_none());

    // How a table is read says more than the step above it, also when that step costs more.
    let above = |kind, op, read, index| {
        let (mut root, mut child) = (step(kind, op, None, None), step("scan", read, Some("events"), Some(index)));
        (child["id"], child["subtree_cost"], child["self_cost"]) = (1.into(), 0.1.into(), 0.1.into());
        root["children"] = vec![child].into();
        of(root)
    };
    let said = differs(above("join", "Join", "Scan", "ix_a"), above("sort", "Sort", "Index Scan", "ix_b")).unwrap();
    assert_eq!(said.as_str(), "events: Scan (ix_a) → Index Scan (ix_b)");
}
