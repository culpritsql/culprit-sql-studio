//! Plan insights: plain-language problems in one query plan, each tied to the operators it is about, ranked by how much of
//! the plan's work those operators take, with a fix and a way to verify it.
//!
//! A pure function of the plan, so every surface shows the same thing: diagram badges, the Insights list, the Operations
//! table, findings, the CLI and the MCP server. Rules read SQL Server, Postgres and MySQL plan shapes alike; when an engine
//! (or an estimated plan) doesn't record something a rule needs, the rule stays silent and [`coverage_note_in`] says so in one
//! sentence instead of pretending there's nothing to find.

use culprit_model::i18n::{Message, ReportText};
use culprit_model::{i18n::MessageValue, message};
use std::collections::HashMap;

use culprit_model::EngineId;
use culprit_model::Severity;
use culprit_model::format;
use culprit_model::plan::{
    INDEX_KEEPS_AT_MOST, MISESTIMATE_FACTOR, NodeKind, PlanKind, PlanNode, PlanPurpose, PlanWarning,
    PortablePlan as Plan,
};
use culprit_model::sql::clean_identifier;
use culprit_model::{
    CoverageInput, DateCastIndexUse, ParallelWorkerRows, ParallelWorkerUnit, PlanPolicy, PortablePlanRule, catalog_key,
    t,
};

mod assessment;
pub use assessment::{PlanAssessment, assess_in};
mod catalog;
mod growth;
mod index;
mod index_parent;
pub use index_parent::original_indexed_view_input;
mod parallelism;
pub mod predicates;
mod query;
pub use culprit_model::plan::{PlanRunContext, PlanRunTimes};
mod statistics;

use catalog::table_indexes;
pub use catalog::{
    CHANGED_SINCE_CAPTURE, COST_THRESHOLD, DATABASE_MAXDOP, LIMIT_ROWS, SERVER_MAXDOP, TABLE_GONE, TABLE_INDEXES,
};
use index::*;
use parallelism::*;
use predicates::*;
use query::*;
use statistics::*;

pub use culprit_model::plan::{
    InsightArea, MATERIAL_MS, PlanInsight, PlanInsights, condition_count, fixed_filtered_guess,
};

/// The table an index insight is about, where it is gone from the database: there is nothing to create, whatever the
/// plan read, and nothing to check while it is gone.
pub fn table_gone(plan: &Plan, insight: &PlanInsight) -> Option<String> {
    if insight.area != InsightArea::Index {
        return None;
    }
    let nodes = plan.nodes();
    insight.nodes.iter().find_map(|id| nodes.iter().find(|n| n.id == *id)?.facts().table_missing.clone())
}

/// Rows of the lookups/loops a rule needs before it's worth saying anything.
const MANY_RUNS: f64 = 1_000.0;
const MANY_LOOPS: f64 = 10_000.0;

/// The materiality gate (`Draft::finish`): an insight is more than Low only when the operators it is about handle at
/// least this many rows (`MANY_ROWS`) in a plan that does real work (`MATERIAL_MS`).
const MANY_ROWS: f64 = 10_000.0;

/// The note on a plan that updates optimizer statistics: no query advice applies to it.
fn statistics_note() -> ReportText {
    message!("insight.note.statistics_maintenance").into()
}

mod input;
pub use input::PlanInput;

/// Downgrade structural-only plan insights when no matched statement execution metrics exist:
/// every item's severity drops to [`Severity::Low`], executable `fix_sql` is withheld, and `scan_context` is marked.
pub fn structural_fallback_insights(mut items: Vec<PlanInsight>, note: Message) -> PlanInsights {
    for item in &mut items {
        item.severity = Severity::Low;
        item.fix_sql = None;
    }
    PlanInsights { scan_context: Some(true), items, note: Some(note.into()) }
}

pub fn annotate_in(view: PlanInput<'_>) -> PlanInsights {
    annotation_for(view)
}

/// Regenerate findings from the admitted facts. Recorded output can only restrict the result.
pub fn reopen_insights(view: PlanInput<'_>) -> PlanInsights {
    reopen_with_restrictions(view, view.wire().insights.as_ref())
}

pub(crate) fn reopen_with_restrictions(view: PlanInput<'_>, recorded: Option<&PlanInsights>) -> PlanInsights {
    let mut regenerated = annotate_in(view);
    let Some(recorded) = recorded else { return regenerated };
    restrict_recorded(&mut regenerated, recorded);
    regenerated
}

fn restrict_recorded(regenerated: &mut PlanInsights, recorded: &PlanInsights) {
    let contextual = recorded.scan_context != Some(false);
    if contextual {
        regenerated.scan_context = Some(true);
        let note = message!("core.redact.plan.scan_context");
        regenerated.note = Some(match regenerated.note.take() {
            Some(existing) => Message::append_paragraph(existing.into_message(), note).into(),
            None => note.into(),
        });
    }
    for insight in &mut regenerated.items {
        let mut restricted = contextual;
        for saved in recorded.items.iter().filter(|saved| saved.rule == insight.rule && saved.nodes == insight.nodes) {
            insight.severity = insight.severity.min(saved.severity);
            if saved.fix_sql.is_none() {
                insight.fix_sql = None;
            }
            restricted |= saved.scan_context != Some(false);
        }
        if restricted {
            insight.scan_context = Some(true);
            insight.fix_sql = None;
            if insight.area == InsightArea::Index {
                insight.fix = message!("core.redact.plan.index_context").into();
            }
            insight.verify = message!("core.redact.plan.verify_context").into();
        }
    }
}

fn annotation_for(input: PlanInput<'_>) -> PlanInsights {
    PlanInsights { scan_context: Some(false), items: insights_in(input), note: coverage_note_in(input) }
}

/// What this plan can't show, and which run it was made from. Transitional saved entry retained for callers still moving
/// to checked inputs.
#[doc(hidden)]
pub fn coverage_note_in(input: PlanInput<'_>) -> Option<ReportText> {
    let facts = input.wire().facts();
    let stops =
        facts.sample_limit_rows.map(|rows| message!("insight.note.sample_limit", rows = MessageValue::Count(rows)));
    let sample = facts.sample_source.map(|source| source.message());
    let known = uncovered(input).map(ReportText::into_message);
    known.into_iter().chain(sample).chain(stops).reduce(Message::append_paragraph).map(Into::into)
}

fn uncovered(input: PlanInput<'_>) -> Option<ReportText> {
    let plan = input.wire();
    // A generic plan first needs a representative execution, independent of statement purpose.
    if plan.kind != PlanKind::Actual && (plan.kind == PlanKind::Generic || plan.facts().generic_plan_reason.is_some()) {
        let key = input.coverage_wording().generic_override.unwrap_or(catalog_key!("insight.note.generic"));
        return Some(plan_key_message(key).into());
    }
    match input.purpose() {
        PlanPurpose::StatisticsMaintenance => return Some(statistics_note()),
        PlanPurpose::SchemaChange => return Some(message!("insight.note.changes_schema").into()),
        PlanPurpose::Statement => {}
    }
    let coverage = CoverageInput {
        observed_actuals: has_actuals(plan),
        flavor: plan.facts().flavor.as_deref(),
        version: plan.facts().server_version.as_deref(),
    };
    input.coverage_wording().regular_note(coverage).map(|key| plan_key_message(key).into())
}

pub(crate) fn plan_key_message(key: culprit_model::i18n::CatalogKey<'static>) -> Message {
    Message::catalog(key, &[])
}

fn has_actuals(plan: &Plan) -> bool {
    plan.kind == PlanKind::Actual || plan.nodes().iter().any(|n| n.act_rows.is_some())
}

/// Transitional saved entry retained for callers still moving to checked inputs.
#[doc(hidden)]
pub fn insights_in(input: PlanInput<'_>) -> Vec<PlanInsight> {
    if input.purpose() != PlanPurpose::Statement {
        return Vec::new();
    }
    let cx = Cx::from_input(input);
    let rules: &[fn(&Cx) -> Vec<Draft>] = &[
        growth::deep_pagination,
        scan_filter,
        non_sargable,
        leading_wildcard,
        not_in,
        parallel_skew,
        spill,
        misestimate,
        nested_loops,
        big_sort,
        no_join_predicate,
        slow_compile,
        correlated_subquery,
    ];
    let mut out: Vec<PlanInsight> = Vec::new();
    for rule in rules {
        for d in rule(&cx) {
            if out.iter().any(|o| o.rule == d.rule && o.nodes.first() == d.nodes.first())
                || on_system_objects(&cx, &d)
                || index_parent::is_original_indexed_view(&cx, &d)
            {
                continue;
            }
            let mut insight = d.finish(&cx);
            // An index for a table that is gone: nothing to create, whatever the plan read.
            if let Some(table) = table_gone_label(cx.plan, &insight, cx.input.policy()) {
                insight.fix = culprit_model::message!("insight.table_gone.fix", table = table).into();
                insight.fix_sql = None;
                insight.verify = culprit_model::message!("insight.table_gone.verify").into();
            }
            out.push(insight);
        }
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.impact.total_cmp(&a.impact)));
    out
}

/// Whether an insight advises an index, a rewrite or statistics for nothing but the engine's own objects: a monitoring
/// query's plan reads the catalog, whose tables and views no one can index, rewrite or analyze. Its objects are those
/// of the operators it is about, or of everything below one that reads none (a sort, a join, the whole plan).
fn on_system_objects(cx: &Cx, d: &Draft) -> bool {
    if !matches!(d.area, InsightArea::Index | InsightArea::Query | InsightArea::Statistics) {
        return false;
    }
    let policy = cx.input.policy();
    let mut objects: Vec<(String, bool)> = Vec::new();
    let push_node = |list: &mut Vec<(String, bool)>, node: &PlanNode| {
        if let Some(object) = actionable_object_for_grammar(policy, node) {
            list.push((object, is_qualified_node(policy.plan, node)));
        }
    };
    // A warning on the plan itself may highlight no operator (for example a compilation-time conversion warning).
    // Its scope is the whole plan, just like a warning attached to the root, not an absence of catalog evidence.
    if d.nodes.is_empty() {
        for n in &cx.nodes {
            push_node(&mut objects, n);
        }
    }
    for n in d.nodes.iter().filter_map(|id| cx.node(*id)) {
        let mut involved = Vec::new();
        if d.subtree || n.object.is_none() {
            n.walk(&mut involved);
        } else {
            involved.push(n);
        }
        for node in involved {
            push_node(&mut objects, node);
        }
    }
    let catalog_plan = reads_only_the_catalog(cx.input);
    !objects.is_empty()
        && objects.into_iter().all(|(o, qualified)| cx.input.is_system_object(&o) || (catalog_plan && !qualified))
}

/// Whether a SQL Server plan names a schema only for the engine's own objects. Its internal table-valued functions
/// (Query Store's `QUERY_STORE_RUNTIME_STATS_INTERVAL`, the in-memory halves of `sys.query_store_*`) and table
/// variables carry no schema; in a plan whose every schema-qualified object is the catalog's, they are the catalog's
/// too. Other engines name tables without a schema when the session has none, so only SQL Server, which always names
/// the schema of an application's table, reads a missing one this way.
fn reads_only_the_catalog(input: PlanInput<'_>) -> bool {
    if !input.infer_unqualified_catalog_objects() {
        return false;
    }
    let policy = input.policy().plan;
    let nodes = input.wire().nodes();
    let mut qualified =
        nodes.iter().filter(|n| is_qualified_node(policy, n)).filter_map(|n| n.object.as_deref()).peekable();
    qualified.peek().is_some() && qualified.all(|o| input.is_system_object(o))
}

/// Transitional saved entry retained for callers still moving to checked inputs.
#[doc(hidden)]
pub fn whole_read_matters_in(input: PlanInput<'_>, n: &PlanNode) -> bool {
    if !n.reads_table_whole() {
        return false;
    }
    let object = n.object.as_deref().unwrap_or_default();
    if input.is_system_object(object) || (!is_qualified_node(input.policy().plan, n) && reads_only_the_catalog(input)) {
        return false;
    }
    let bar = culprit_model::plan::SCAN_ROWS;
    n.table_rows.is_some_and(|rows| rows >= bar) || n.rows_read_total().is_some_and(|rows| rows >= bar)
}

// ── context ──────────────────────────────────────────────────────────────────────────────────────

struct Cx<'a> {
    input: PlanInput<'a>,
    date_cast_index_use: DateCastIndexUse,
    parallel_worker_rows: Option<ParallelWorkerRows>,
    plan: &'a Plan,
    nodes: Vec<&'a PlanNode>,
    node_ids_unique: bool,
    parent: HashMap<u32, &'a PlanNode>,
    total: f64,
    /// Whether the plan does real work (see `MATERIAL_MS`).
    material: bool,
    /// Whether the plan can state cost shares for unguessed steps.
    states_shares: bool,
    /// Steps whose cost rests on a default guess for a parameter ([`Plan::guesses`]).
    guessed: Vec<u32>,
}

impl<'a> Cx<'a> {
    fn from_input(input: PlanInput<'a>) -> Self {
        let plan = input.wire();
        let nodes = plan.nodes();
        let mut parent = HashMap::new();
        for n in &nodes {
            for c in &n.children {
                parent.insert(c.id, *n);
            }
        }
        // Under a Postgres Limit, children's costs assume they run to completion and add up to more than the root's.
        let own: f64 = nodes.iter().map(|n| n.self_cost).sum();
        let total = plan.total_cost.max(plan.root.subtree_cost).max(own);
        let material = input.does_real_work();
        let states_shares = plan.weighed() && material && input.uncosted_steps().is_empty();
        let guessed = plan.guesses().into_iter().map(|(id, _)| id).collect();
        Cx {
            input,
            date_cast_index_use: input.date_cast_index_use(),
            parallel_worker_rows: input.parallel_worker_rows(),
            plan,
            nodes,
            node_ids_unique: plan.root.has_unique_node_ids(),
            parent,
            total: if total > 0.0 { total } else { 1.0 },
            material,
            states_shares,
            guessed,
        }
    }

    /// "45% of this plan's work." where the plan states the share of these steps ([`stated_share`]), else nothing: a
    /// cheap plan's or a guessed step's share of the cost isn't where the statement's work is.
    fn work_sentence(&self, impact: f64, nodes: &[u32]) -> Option<Message> {
        self.states_share(nodes).then(|| message!("insight.work_share", share = MessageValue::Percent(impact)))
    }

    /// Whether the plan states a share of its work for these steps: the one rule of [`stated_share`].
    fn states_share(&self, nodes: &[u32]) -> bool {
        self.states_shares && !nodes.iter().any(|id| self.guessed.contains(id))
    }

    fn node(&self, id: u32) -> Option<&'a PlanNode> {
        self.nodes.iter().find(|n| n.id == id).copied()
    }

    fn share(&self, n: &PlanNode) -> f64 {
        (n.self_cost / self.total).clamp(0.0, 1.0)
    }

    fn subtree(&self, n: &PlanNode) -> f64 {
        (n.subtree_cost / self.total).clamp(0.0, 1.0)
    }

    fn parent(&self, n: &PlanNode) -> Option<&'a PlanNode> {
        self.parent.get(&n.id).copied()
    }

    /// The steps above `n`, nearest first. Parents are found by id, so a plan whose ids repeat (damaged or hand-edited
    /// text) can lead back to a step already passed: the walk stops after as many steps as the plan has.
    fn ancestors(&self, n: &PlanNode) -> impl Iterator<Item = &'a PlanNode> + '_ {
        let mut cur = self.parent(n);
        std::iter::from_fn(move || {
            let p = cur?;
            cur = self.parent(p);
            Some(p)
        })
        .take(self.nodes.len())
    }

    fn statement(&self) -> String {
        self.plan.statement.clone().unwrap_or_default().to_ascii_lowercase()
    }
}

struct Draft {
    rule: culprit_model::plan::PlanRuleId,
    area: InsightArea,
    floor: Severity,
    cap: Severity,
    impact: f64,
    nodes: Vec<u32>,
    index_hint: Option<culprit_model::plan::PlanIndexHint>,
    /// Exact original node selected as an objectless operator’s index-advice subject.
    index_subject_node: Option<u32>,
    /// The insight is about everything below its first operator (the whole plan, a parallel branch): the materiality
    /// gate counts the rows of the busiest operator there.
    subtree: bool,
    /// Time the problem itself measurably costs (compiling, JIT, waiting for memory): the gate weighs that instead of
    /// rows.
    cost_ms: Option<f64>,
    /// `impact` is the rule's weight, not a share (see [`PlanInsight::fixed_weight`]).
    fixed_weight: bool,
    title: Message,
    detail: Message,
    fix: Message,
    fix_sql: Option<culprit_model::AdviceSql>,
    verify: Message,
}

impl Draft {
    fn new(rule: culprit_model::plan::PlanRuleId, area: InsightArea, impact: f64, nodes: Vec<u32>) -> Draft {
        Draft {
            rule,
            area,
            floor: Severity::Low,
            cap: Severity::High,
            impact,
            nodes,
            index_hint: None,
            index_subject_node: None,
            subtree: false,
            cost_ms: None,
            fixed_weight: false,
            title: Message::from(""),
            detail: Message::from(""),
            fix: Message::from(""),
            fix_sql: None,
            verify: Message::from(""),
        }
    }

    /// Severity from the share of the plan's work, within the rule's floor and cap, then the one materiality gate: at
    /// most Low unless the problem costs real work (`MANY_ROWS` rows in a material plan, or `MATERIAL_MS` of its own),
    /// so no floor lifts a cheap plan's quirk.
    fn finish(self, cx: &Cx) -> PlanInsight {
        let by_impact = if self.fixed_weight {
            Severity::Low
        } else if self.impact >= 0.3 {
            Severity::High
        } else if self.impact >= 0.08 {
            Severity::Medium
        } else {
            Severity::Low
        };
        let mut severity = by_impact.max(self.floor).min(self.cap);
        if !self.material(cx) {
            severity = severity.min(Severity::Low);
        }
        PlanInsight {
            scan_context: Some(false),
            rule: self.rule,
            area: self.area,
            severity,
            impact: (self.impact * 1000.0).round() / 1000.0,
            fixed_weight: self.fixed_weight,
            nodes: self.nodes,
            index_hint: self.index_hint,
            title: self.title.into(),
            detail: self.detail.into(),
            fix: self.fix.into(),
            fix_sql: self.fix_sql,
            verify: self.verify.into(),
        }
    }

    fn material(&self, cx: &Cx) -> bool {
        if let Some(ms) = self.cost_ms {
            return ms >= MATERIAL_MS;
        }
        let mut involved: Vec<&PlanNode> = Vec::new();
        for n in self.nodes.iter().filter_map(|id| cx.node(*id)) {
            if self.subtree {
                n.walk(&mut involved);
            } else {
                involved.push(n);
            }
        }
        cx.material && involved.into_iter().map(handled).fold(0.0, f64::max) >= MANY_ROWS
    }
}

/// The plan and the insights rendered from it form one presentation input.
pub struct AdmittedInsights<'a> {
    plan: PlanInput<'a>,
    insights: PlanInsights,
}

impl<'a> AdmittedInsights<'a> {
    pub fn insights(&self) -> &PlanInsights {
        &self.insights
    }

    /// Move the derived insights out together with the shares attributable to this exact plan.
    pub fn into_items_with_shares(self) -> Vec<(PlanInsight, Option<f64>)> {
        let shares: Vec<_> = self.insights.items.iter().map(|insight| self.share_of_item(insight)).collect();
        self.insights.items.into_iter().zip(shares).collect()
    }

    pub fn stated_share(&self, insight: &PlanInsight) -> Option<f64> {
        let insight = self.insights.items.iter().find(|&item| std::ptr::eq(item, insight))?;
        self.share_of_item(insight)
    }

    fn share_of_item(&self, insight: &PlanInsight) -> Option<f64> {
        let nodes = self.plan.wire().nodes();
        if insight.nodes.is_empty() || insight.nodes.iter().any(|id| !nodes.iter().any(|node| node.id == *id)) {
            return None;
        }
        stated_share_for(self.plan, insight)
    }
}

/// Keep shares associated with the exact plan that produced the insights.
pub fn associated_insights(view: PlanInput<'_>, insights: PlanInsights) -> AdmittedInsights<'_> {
    AdmittedInsights { plan: view, insights }
}

/// Derive evidence from this plan under its admitted policy. Saved annotations are output, not proof.
pub fn insight_set_in(view: PlanInput<'_>) -> AdmittedInsights<'_> {
    AdmittedInsights { plan: view, insights: annotate_in(view) }
}

pub(crate) fn stated_share_for(input: PlanInput<'_>, insight: &PlanInsight) -> Option<f64> {
    let guessed = input.wire().guesses();
    let rests_on_guess = insight.nodes.iter().any(|id| guessed.iter().any(|(g, _)| g == id));
    (!insight.fixed_weight && input.states_shares() && !rests_on_guess).then_some(insight.impact)
}

/// What a statement's runs measured against a plan that does no real work ([`does_real_work`]): whether they run as
/// cheaply as it is costed, or why not. The one reading behind [`runs_cheaply`] and every sentence that says why no
/// step of such a plan is given a share of its cost: a misestimate isn't "cheap", and nor is a scan of a whole table
/// big enough to matter ([`whole_read_matters_in`]; all 2 rows of `pg_database` are no reason).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CheapPlanRuns {
    /// The plan does real work, or weighs no steps: nothing to say here.
    NotCheap,
    /// Its runs are as cheap as its plan: the time is the call itself.
    Cheap,
    /// Without the statement's reads and rows, nothing says how its runs compare.
    Unmeasured,
    /// Its runs return or change far more rows than the plan expected (`expected` a run, as `rows` a run).
    MoreRows { expected: f64, rows: f64 },
    /// Its runs read many pages (rows examined, MySQL). This alone proves no row misestimate: large values and index
    /// maintenance can read many pages for a correctly estimated row.
    MoreReads { reads: f64 },
    /// A step reads a whole table that can weigh on a run on every run (the costliest such scan's id,
    /// [`whole_read_matters_in`]): cheap only while the table is small.
    ScansTable(u32),
    /// Its runs take `MATERIAL_MS` or longer on average (`ms`), which the plan's cost doesn't account for.
    Slow(f64),
}

/// Classify plan runs using observations from the row that carries this admitted plan.
pub fn cheap_plan_runs_in(view: PlanInput<'_>, runs: Option<&PlanRunContext>) -> CheapPlanRuns {
    cheap_plan_runs_with_context(view, runs)
}

pub(crate) fn cheap_plan_runs_with_context(input: PlanInput<'_>, runs: Option<&PlanRunContext>) -> CheapPlanRuns {
    let plan = input.wire();
    if !plan.weighed() || input.does_real_work() {
        return CheapPlanRuns::NotCheap;
    }
    if input.estimated_work_threshold().is_none() {
        return CheapPlanRuns::Unmeasured;
    }
    // A whole read of a small table or of the catalog is no reason the runs cost what they do: the runs are then read as
    // if it weren't there (cheap, or slow).
    let scan = plan
        .nodes()
        .into_iter()
        .filter(|n| whole_read_matters_in(input, n))
        .max_by(|a, b| a.self_cost.total_cmp(&b.self_cost))
        .map(|n| n.id);
    // What the plan expects a run to return or change: PostgreSQL estimates that a modification returns nothing, so
    // what it feeds the modification.
    let root = &plan.root;
    let fed = root.children.first().filter(|_| root.kind == NodeKind::Modify).and_then(PlanNode::stated_rows);
    // Without any estimate there is nothing the runs could be more than.
    let expected = root.stated_rows().into_iter().chain(fed).reduce(f64::max).map(|rows| rows.max(1.0));
    let reads = runs.and_then(|runs| runs.reads_per_execution);
    let rows = runs.and_then(|runs| runs.rows_handled_per_execution);
    let mean = runs.and_then(|runs| runs.times.as_ref()).map(|times| times.mean_time_ms);
    if let (Some(expected), Some(rows)) = (expected, rows)
        && rows >= expected * MISESTIMATE_FACTOR
        && rows >= culprit_model::plan::MISESTIMATE_MIN_ROWS
    {
        return CheapPlanRuns::MoreRows { expected, rows };
    }
    if let (Some(reads), Some(handled)) = (reads, rows.or(expected))
        && reads > LOOKUP_PAGES_PER_ROW * handled.max(1.0)
    {
        return CheapPlanRuns::MoreReads { reads };
    }
    if let Some(id) = scan {
        return CheapPlanRuns::ScansTable(id);
    }
    if let Some(ms) = mean.filter(|ms| *ms >= MATERIAL_MS) {
        return CheapPlanRuns::Slow(ms);
    }
    if runs.is_some() && (reads.is_none() || rows.is_none() || expected.is_none()) {
        CheapPlanRuns::Unmeasured
    } else {
        CheapPlanRuns::Cheap
    }
}

/// Pages a run may read for each row it returns or changes and still be finding its rows through indexes: a descent of
/// a B-tree is three or four pages, and a run makes one or two per row it reads (a seek, then a lookup) or, for a
/// write, one per index it maintains and per foreign key it checks. MySQL counts rows examined instead, about one per
/// row for a lookup, so the bar is generous there.
const LOOKUP_PAGES_PER_ROW: f64 = 32.0;

/// Transitional saved entry retained for callers still moving to checked inputs.
#[doc(hidden)]
pub fn has_insight_in(input: PlanInput<'_>, rule: culprit_model::plan::PlanRuleId, node: &PlanNode) -> bool {
    insights_in(input).iter().any(|i| i.rule == rule && i.nodes.contains(&node.id))
}

/// Whether every spill the plan reports is too small to matter: each wrote less than `SPILL_MATERIAL_BYTES`, where the
/// `spill` insight stops at Low. False when a spill's size isn't known.
pub fn spills_are_minor(plan: &Plan) -> bool {
    let spills: Vec<&PlanNode> =
        plan.nodes().into_iter().filter(|n| n.warnings.contains(&PlanWarning::Spill)).collect();
    !spills.is_empty()
        && spills.iter().all(|n| parallelism::spilled_bytes(n).is_some_and(|bytes| bytes < SPILL_MATERIAL_BYTES))
}

/// Transitional saved entry retained for callers still moving to checked inputs.
#[doc(hidden)]
pub fn working_step_in(input: PlanInput<'_>) -> Option<&PlanNode> {
    input.wire().hottest().filter(|_| input.does_real_work())
}

/// The statement's measured run time, when the plan has one.
fn elapsed_ms(plan: &Plan) -> Option<f64> {
    plan.facts()
        .elapsed_ms
        .or_else(|| plan.root.act_time_ms.filter(|_| plan.kind == PlanKind::Actual))
        .filter(|ms| ms.is_finite() && *ms >= 0.0 && (*ms > 0.0 || culprit_model::plan::self_times(plan).is_some()))
}

/// Rows an operator handles: what it reads, returns, or takes from its inputs.
fn handled(n: &PlanNode) -> f64 {
    n.children.iter().map(rows_out).fold(rows_read(n).max(rows_out(n)), f64::max)
}

// ── helpers ──────────────────────────────────────────────────────────────────────────────────────

/// Rows an operator hands to its parent across all its executions.
fn rows_out(n: &PlanNode) -> f64 {
    n.act_rows.unwrap_or_else(|| n.est_rows_total())
}

/// Rows an operator read (see `PlanNode::rows_read_total`), else what it returned.
fn rows_read(n: &PlanNode) -> f64 {
    n.rows_read_total().unwrap_or_else(|| rows_out(n))
}

fn actionable_relation<'a>(
    policy: &culprit_model::PlanProfile,
    n: &'a PlanNode,
) -> Option<&'a culprit_model::plan::PlanRelationName> {
    if policy.advises_parent_for(n.facts().table_kind.as_deref())
        && let Some(parent) = &n.names.partition_parent
    {
        return Some(parent);
    }
    n.names.relation.as_ref()
}

fn is_qualified_node(policy: &culprit_model::PlanProfile, n: &PlanNode) -> bool {
    if let Some(relation) = actionable_relation(policy, n) {
        return relation.schema.is_some() || relation.catalog.is_some();
    }
    n.object
        .as_deref()
        .is_some_and(|object| culprit_model::sql::identifier_parts(object).is_some_and(|parts| parts.len() >= 2))
}

/// Raw unqualified relation leaf strictly for internal equality/lookups and generated SQL names, never for prose.
fn node_table_leaf_raw(policy: &culprit_model::PlanProfile, n: &PlanNode) -> Option<String> {
    actionable_relation(policy, n)
        .map(|relation| relation.relation.as_str().to_owned())
        .or_else(|| n.object.as_deref().map(table_leaf))
}

/// Display relation leaf for prose, strictly quoted under the plan's grammar when non-plain.
fn node_table_label(policy: PlanPolicy, n: &PlanNode) -> Option<String> {
    let grammar = policy.grammar();
    actionable_relation(policy.plan, n)
        .map(|relation| culprit_model::plan::format_plan_ident_for_grammar(relation.relation.as_str(), grammar))
        .or_else(|| actionable_object_for_grammar(policy, n).map(|object| table_leaf(&object)))
}

fn has_non_plain_part(
    relation: &culprit_model::plan::PlanRelationName,
    grammar: &culprit_model::GrammarProfile,
) -> bool {
    relation
        .catalog
        .iter()
        .chain(&relation.schema)
        .chain(std::iter::once(&relation.relation))
        .any(|part| !grammar.is_regular_identifier(part.as_str()))
}

fn actionable_object_for_grammar(policy: PlanPolicy, n: &PlanNode) -> Option<String> {
    let grammar = policy.grammar();
    if policy.plan.advises_parent_for(n.facts().table_kind.as_deref())
        && let Some(parent) = &n.names.partition_parent
    {
        return Some(relation_label_for_grammar(parent, grammar));
    }
    if let Some(relation) = &n.names.relation
        && (n.object.is_none() || has_non_plain_part(relation, grammar))
    {
        return Some(relation_label_for_grammar(relation, grammar));
    }
    n.object.clone()
}

/// The unqualified relation leaf a subtree reads first for display, strictly quoted under `grammar` when non-plain.
fn first_object_label(grammar: &culprit_model::GrammarProfile, n: &PlanNode) -> Option<String> {
    let node = first_object_node(n)?;
    node.names
        .relation
        .as_ref()
        .map(|relation| culprit_model::plan::format_plan_ident_for_grammar(relation.relation.as_str(), grammar))
        .or_else(|| node.object.as_deref().map(table_leaf))
}

fn table_gone_label(plan: &Plan, insight: &PlanInsight, policy: PlanPolicy) -> Option<String> {
    let table = table_gone(plan, insight)?;
    let grammar = policy.grammar();
    let nodes = plan.nodes();
    if let Some(relation) = insight.nodes.iter().find_map(|id| {
        let node = nodes.iter().find(|n| n.id == *id)?;
        node.facts().table_missing.as_ref()?;
        node.advice_relation(policy.plan)
    }) {
        return Some(culprit_model::plan::format_plan_ident_for_grammar(relation.relation.as_str(), grammar));
    }
    Some(culprit_model::plan::format_plan_ident_for_grammar(&table_leaf(&table), grammar))
}
fn first_object_node(n: &PlanNode) -> Option<&PlanNode> {
    if n.names.relation.is_some() || n.object.is_some() {
        return Some(n);
    }
    n.children.iter().find_map(first_object_node)
}

/// `n` as a message's plural number, for a count written with [`rows_text`]: exactly 1 where it rounds to one, so it
/// agrees with the "1" written.
fn plural_n(n: f64) -> f64 {
    if (n - 1.0).abs() < 0.05 { 1.0 } else { n }
}

/// Whether something a message names is known, for its `select` (`{named, select, true {{columns}} other {..}}`).
fn known(yes: bool) -> &'static str {
    if yes { "true" } else { "other" }
}

/// Row counts read as whole rows once they're past a handful (14, not 14.0); averages below 10 keep a decimal.
fn rows_text(n: f64) -> String {
    format::plan_rows(n).render_text()
}

/// Everything an operator compares: seek/index condition and filter.
pub fn conditions(n: &PlanNode) -> String {
    [n.seek_predicate.as_deref(), n.predicate.as_deref()].into_iter().flatten().collect::<Vec<_>>().join(" AND ")
}

pub fn relation_label_for_grammar(
    name: &culprit_model::plan::PlanRelationName,
    grammar: &culprit_model::GrammarProfile,
) -> String {
    culprit_model::plan::format_plan_relation_for_grammar(name, grammar)
}

fn table_leaf(table: &str) -> String {
    culprit_model::sql::identifier_parts(table)
        .and_then(|mut parts| parts.pop())
        .unwrap_or_else(|| clean_identifier(table))
}

/// A spill smaller than this is at most Low: it costs little next to the work around it.
const SPILL_MATERIAL_BYTES: f64 = 1024.0 * 1024.0;

pub(crate) fn with_owner<
    F: culprit_model::plan::NativePlanFacts,
    E: culprit_model::EngineOwners<EngineId> + 'static,
>(
    wire: &culprit_model::plan::PlanWire<F>,
    owner: &culprit_model::plan::PlanRegistration<F, E>,
    context: &culprit_model::plan::PlanViewContext<'_>,
    recorded: Option<&PlanInsights>,
) -> culprit_model::Result<PlanInsights> {
    let input = PlanInput::for_policy(wire.portable(), *owner.policy)?;
    let mut insights = annotation_for(input);
    if input.purpose() == PlanPurpose::Statement
        && let Some(hooks) = owner.hooks
    {
        let contribution =
            culprit_model::plan::ContributionInput { plan: wire.portable(), policy: owner.policy, context };
        (hooks.insights)(contribution, wire.native(), &mut insights.items)?;
    }
    for insight in &mut insights.items {
        if let Some(table) = table_gone_label(wire, insight, *owner.policy) {
            insight.fix = culprit_model::message!("insight.table_gone.fix", table = table).into();
            insight.fix_sql = None;
            insight.verify = culprit_model::message!("insight.table_gone.verify").into();
        }
    }
    if let Some(recorded) = recorded {
        restrict_recorded(&mut insights, recorded);
    }
    insights.items.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.impact.total_cmp(&a.impact)));
    Ok(insights)
}

#[cfg(test)]
mod tests {
    use culprit_model::plan::{PlanFacts, PlanKind, PlanSampleSource};
    use culprit_model::profile::PlanProfile;
    use culprit_model::{PlanQueryWork, Properties};

    use super::*;

    fn step(id: u32, op: &str, kind: NodeKind, rows: Option<f64>, children: Vec<PlanNode>) -> PlanNode {
        let mut node = PlanNode {
            id,
            names: Default::default(),
            op: op.into(),
            kind,
            detail: None,
            object: None,
            index: None,
            seek_predicate: None,
            predicate: None,
            est_rows: 0.0,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: 1.0,
            self_cost: 1.0,
            act_time_ms: None,
            runtime: None,
            warnings: Vec::new(),
            props: Properties::new(),
            facts: Default::default(),
            children,
        };
        node.set_stated_rows(rows);
        node
    }

    /// The plan of an engine that infers joins without a condition and states when a plan is cheap.
    fn with_input<T>(root: PlanNode, ask: impl FnOnce(PlanInput<'_>) -> T) -> T {
        with_facts(root, PlanFacts::default(), ask)
    }

    fn with_facts<T>(root: PlanNode, facts: PlanFacts, ask: impl FnOnce(PlanInput<'_>) -> T) -> T {
        let profile = PlanProfile {
            plan_work_threshold: |_| Some(1_000.0),
            nested_loop_conditions_support_cross_join_inference: true,
            ..*crate::redact::test_plan_policy().plan
        };
        let plan = Plan { facts, ..plan_of(PlanKind::Estimated, root) };
        ask(PlanInput::for_policy(&plan, policy_of(profile)).unwrap())
    }

    fn plan_of(kind: PlanKind, root: PlanNode) -> Plan {
        Plan {
            engine: crate::redact::test_plan_policy().id.clone(),
            statement: None,
            kind,
            total_cost: 1.0,
            root,
            warnings: Vec::new(),
            index_hints: Vec::new(),
            props: Properties::new(),
            facts: PlanFacts::default(),
            raw: None,
            insights: None,
            view: None,
        }
    }

    fn policy_of(profile: PlanProfile) -> PlanPolicy {
        PlanPolicy { plan: Box::leak(Box::new(profile)), ..crate::redact::test_plan_policy() }
    }

    fn reads(id: u32, object: &str, expected: f64, rows: f64, runs: f64) -> PlanNode {
        let mut scan = step(id, "Table scan", NodeKind::Scan, Some(expected), Vec::new());
        scan.object = Some(object.into());
        (scan.act_rows, scan.act_executions, scan.est_executions) = (Some(rows), Some(runs), runs);
        scan
    }

    #[test]
    fn a_loop_that_the_engine_judges_itself_gets_no_second_verdict() {
        static JUDGED: PlanQueryWork = PlanQueryWork { judges_loop: Some(|_| true), ..PlanQueryWork::NONE };
        let outer = reads(2, "orders", 10.0, 20_000.0, 1.0);
        let inner = reads(3, "items", 1.0, 20_000.0, 20_000.0);
        let join = step(1, "Nested loop", NodeKind::Join, Some(20_000.0), vec![outer, inner]);
        let plan = plan_of(PlanKind::Actual, join);
        let loops = |query_work| {
            let profile = PlanProfile { query_work, ..*crate::redact::test_plan_policy().plan };
            let found = insights_in(PlanInput::for_policy(&plan, policy_of(profile)).unwrap());
            found.iter().filter(|insight| insight.rule == PortablePlanRule::NestedLoops.id()).count()
        };
        assert_eq!((loops(&PlanQueryWork::NONE), loops(&JUDGED)), (1, 0));
    }

    #[test]
    fn the_engine_judges_two_runs_only_with_the_same_statement_and_inputs() {
        use crate::plan_compare::{NativeRuntimeInputPair, NativeRuntimeInputRelation::*, compare_native_pair_in};
        use culprit_model::plan::{CompareNativeInputs, NoNativePlanFacts, RuntimeInputs, SameInputFinding};
        let run = |kind, statement: &str| Plan {
            statement: Some(statement.into()),
            ..plan_of(kind, reads(1, "orders", 1.0, 1.0, 1.0))
        };
        let actual = run(PlanKind::Actual, "SELECT 1");
        let judged = |other: &Plan, compare: CompareNativeInputs<NoNativePlanFacts>| {
            let inputs = RuntimeInputs {
                compare,
                judge_same: |[(_, a), (_, b)]| {
                    let title = format!("{a} read more than {b}");
                    Some(SameInputFinding { title, detail: "Its lookups did.".into(), steps: [3, 7] })
                },
            };
            let pair = NativeRuntimeInputPair::new(&inputs, (&actual, None), (other, None));
            let [a, b] =
                [&actual, other].map(|plan| PlanInput::for_policy(plan, crate::redact::test_plan_policy()).unwrap());
            let diff = compare_native_pair_in(pair, a, b, "cached", "fresh", Default::default()).unwrap();
            let found = diff.scenarios.into_iter().find(|found| found.title == "cached read more than fresh");
            found.map(|found| (found.a, found.b))
        };
        let same = run(PlanKind::Actual, "SELECT 1");
        assert_eq!(judged(&same, |_, _| Same), Some((Some(3), Some(7))));
        assert_eq!((judged(&same, |_, _| Different), judged(&same, |_, _| Unavailable)), (None, None));
        assert_eq!(judged(&run(PlanKind::Actual, "SELECT 2"), |_, _| Same), None);
        assert_eq!(judged(&run(PlanKind::Estimated, "SELECT 1"), |_, _| Same), None);
    }

    fn runs(rows: Option<f64>, reads: f64) -> PlanRunContext {
        PlanRunContext {
            reads_per_execution: Some(reads),
            rows_handled_per_execution: rows,
            times: None,
            writes_rows: false,
            read_unit: culprit_model::ReadUnit::Pages,
        }
    }

    #[test]
    fn a_plan_says_which_run_it_was_made_from_and_where_that_run_stops() {
        let note = |facts: PlanFacts| {
            with_facts(step(1, "Table scan", NodeKind::Scan, Some(5.0), Vec::new()), facts, coverage_note_in)
        };
        let sampled = |rows| PlanFacts {
            sample_source: Some(PlanSampleSource::History),
            sample_limit_rows: rows,
            ..Default::default()
        };
        let source = "Planned from the latest run in performance_schema's statement history.";
        let stops = "The sampled run has a LIMIT of 50, so a small result says nothing about how many rows the filter \
                     matches.";
        assert_eq!(note(PlanFacts::default()), None);
        assert_eq!(note(sampled(None)).as_deref(), Some(source));
        assert_eq!(note(sampled(Some(50.0))).as_deref(), Some(format!("{source} {stops}").as_str()));

        // What the plan can't show comes first, and nothing of it is lost.
        let generic = PlanFacts { generic_plan_reason: Some("parameters".into()), ..Default::default() };
        let known = note(generic.clone()).unwrap().to_string();
        let both = note(PlanFacts { sample_source: Some(PlanSampleSource::History), ..generic }).unwrap();
        assert_eq!(both.as_str(), format!("{known} {source}"));

        // A reader without access to values reads the same sentences. Only a number can stand where the limit is.
        let grammar = crate::redact::test_plan_policy().grammar();
        let shared = |message: Message| message.shared(grammar).unwrap().render();
        assert_eq!(shared(note(sampled(Some(50.0))).unwrap().into_message()), format!("{source} {stops}"));
        let planted = shared(message!("insight.note.sample_limit", rows = "SECRET-7"));
        assert!(planted.contains("LIMIT of") && !planted.contains("SECRET-7"), "{planted}");
    }

    /// Only a plan that has run shows with which values it ran.
    #[test]
    fn runs_are_compared_only_with_an_estimate_that_the_plan_states() {
        let judge = |estimate, runs| {
            with_input(step(1, "Index Scan", NodeKind::Seek, estimate, Vec::new()), |plan| {
                cheap_plan_runs_with_context(plan, Some(&runs))
            })
        };
        let more = CheapPlanRuns::MoreRows { expected: 1.0, rows: 5_000.0 };
        assert_eq!(judge(Some(1.0), runs(Some(5_000.0), 10.0)), more);
        assert_eq!(judge(None, runs(Some(5_000.0), 10.0)), CheapPlanRuns::Unmeasured);
        assert_eq!(judge(Some(1.0), runs(None, 33.0)), CheapPlanRuns::MoreReads { reads: 33.0 });
        assert_eq!(judge(Some(1.0), runs(None, 32.0)), CheapPlanRuns::Unmeasured);
        assert_eq!(judge(None, runs(None, 33.0)), CheapPlanRuns::Unmeasured);
        // What a run handles says enough about its reads, whatever the plan expected.
        assert_eq!(judge(None, runs(Some(1.0), 33.0)), CheapPlanRuns::MoreReads { reads: 33.0 });
        assert_eq!(judge(Some(1.0), runs(Some(1.0), 4.0)), CheapPlanRuns::Cheap);
    }

    /// PostgreSQL estimates that an update returns no rows. What feeds it says how many it was planned to change.
    #[test]
    fn a_change_is_compared_with_the_rows_that_feed_it() {
        let judge = |op, kind| {
            let fed = step(2, "Index Scan", NodeKind::Seek, Some(5_000.0), Vec::new());
            with_input(step(1, op, kind, Some(0.0), vec![fed]), |plan| {
                cheap_plan_runs_with_context(plan, Some(&runs(Some(5_000.0), 10.0)))
            })
        };
        assert_eq!(judge("Update", NodeKind::Modify), CheapPlanRuns::Cheap);
        let more = CheapPlanRuns::MoreRows { expected: 1.0, rows: 5_000.0 };
        assert_eq!(judge("Aggregate", NodeKind::Aggregate), more);
    }

    #[test]
    fn runs_do_more_than_planned_from_ten_times_the_rows_and_a_hundred_of_them() {
        let judge = |runs: Option<&PlanRunContext>, expected| {
            with_input(step(1, "Index Scan", NodeKind::Seek, Some(expected), Vec::new()), |plan| {
                cheap_plan_runs_with_context(plan, runs)
            })
        };
        for (expected, rows, more) in
            [(1.0, 99.0, false), (1.0, 100.0, true), (10.0, 100.0, true), (20.0, 199.0, false), (20.0, 200.0, true)]
        {
            let judged = judge(Some(&runs(Some(rows), 1.0)), expected);
            let wanted = if more { CheapPlanRuns::MoreRows { expected, rows } } else { CheapPlanRuns::Cheap };
            assert_eq!(judged, wanted, "{rows} rows instead of {expected}");
        }
        // Thirty-two pages for each row it handles.
        assert_eq!(judge(Some(&runs(Some(2.0), 64.0)), 2.0), CheapPlanRuns::Cheap);
        assert_eq!(judge(Some(&runs(Some(2.0), 65.0)), 2.0), CheapPlanRuns::MoreReads { reads: 65.0 });
        // Nobody measured its reads. Without any runs, the plan is all there is to judge.
        let unread = PlanRunContext { reads_per_execution: None, ..runs(Some(1.0), 0.0) };
        assert_eq!(judge(Some(&unread), 1.0), CheapPlanRuns::Unmeasured);
        assert_eq!(judge(None, 1.0), CheapPlanRuns::Cheap);
    }

    /// What a loop is advised to change that asked `inner` for rows 20,000 times, `each` of them a time. The plan
    /// expected `estimate` rows on the outer side.
    fn looped(runs: f64, estimate: Option<f64>, kind: NodeKind, each: f64) -> Vec<Message> {
        let ran = |id, kind, estimate, rows, runs| {
            let mut side = step(id, "Table access", kind, estimate, Vec::new());
            (side.act_rows, side.act_executions) = (Some(rows), Some(runs));
            side
        };
        let mut inner = ran(3, kind, Some(1.0), runs * each, runs);
        (inner.object, inner.seek_predicate) = (Some("items".into()), Some("a = b".into()));
        let sides = vec![ran(2, NodeKind::Scan, estimate, runs, 1.0), inner];
        let join = step(1, "Nested Loop", NodeKind::Join, Some(runs), sides);
        with_input(join, |plan| query::nested_loops(&Cx::from_input(plan)).into_iter().map(|draft| draft.fix).collect())
    }

    #[test]
    fn a_nested_loop_is_blamed_only_on_an_estimate_that_the_plan_states() {
        let blamed = |estimate| looped(20_000.0, estimate, NodeKind::Seek, 1.0).len();
        assert_eq!([Some(20_000.0), Some(2_001.0), Some(2_000.0), None].map(blamed), [0, 0, 1, 0]);
    }

    #[test]
    fn a_loop_from_ten_thousand_runs_is_fixed_where_the_plan_went_wrong() {
        let (outer, inner) = ("Table access", "items");
        let estimate = [message!("insight.nested_loops.fix.estimate", outer = outer)];
        let index = [message!("insight.nested_loops.fix.index", inner = inner, outer = outer)];
        assert_eq!(looped(10_000.0, Some(1.0), NodeKind::Seek, 1.0), estimate);
        assert_eq!(looped(9_999.0, Some(1.0), NodeKind::Seek, 1.0), []);
        assert_eq!(looped(10_000.0, Some(1.0), NodeKind::Scan, 100.0), estimate, "the estimate comes first");
        assert_eq!(looped(10_000.0, Some(10_000.0), NodeKind::Scan, 100.0), index);
        assert_eq!(looped(10_000.0, Some(10_000.0), NodeKind::Scan, 99.0), []);
    }

    #[test]
    fn a_join_without_a_condition_needs_the_rows_of_both_sides() {
        let crossed = |joined, outer, inner| {
            let sides = vec![
                step(2, "Seq Scan", NodeKind::Scan, outer, Vec::new()),
                step(3, "Seq Scan", NodeKind::Scan, inner, Vec::new()),
            ];
            with_input(step(1, "Nested Loop", NodeKind::Join, joined, sides), |plan| {
                query::cross_joins(&Cx::from_input(plan))
            })
        };
        assert_eq!(crossed(Some(200.0), Some(200.0), Some(1.0)), [1]);
        assert_eq!(crossed(Some(100.0), Some(200.0), Some(1.0)), [1]);
        assert_eq!(crossed(Some(99.0), Some(200.0), Some(1.0)), [0; 0]);
        assert_eq!(crossed(Some(100.0), Some(100.0), Some(1.0)), [1]);
        assert_eq!(crossed(Some(100.0), Some(99.0), Some(1.0)), [0; 0]);
        for unread in [[None, Some(200.0), Some(1.0)], [Some(200.0), None, Some(1.0)], [Some(200.0), Some(200.0), None]]
        {
            assert_eq!(crossed(unread[0], unread[1], unread[2]), [0; 0], "{unread:?}");
        }
    }
}
