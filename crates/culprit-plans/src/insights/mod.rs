//! Plan insights: plain-language problems in one query plan, each tied to the operators it is about, ranked by how much of
//! the plan's work those operators take, with a fix and a way to verify it.
//!
//! A pure function of the plan, so every surface shows the same thing: diagram badges, the Insights list, the Operations
//! table, findings, the CLI and the MCP server. Rules read SQL Server, Postgres and MySQL plan shapes alike; when an engine
//! (or an estimated plan) doesn't record something a rule needs, the rule stays silent and [`coverage_note_in`] says so in one
//! sentence instead of pretending there's nothing to find.

use std::collections::HashMap;

use culprit_model::EngineId;
use culprit_model::Severity;
use culprit_model::format;
use culprit_model::plan::{
    INDEX_KEEPS_AT_MOST, MISESTIMATE_FACTOR, NodeKind, PlanKind, PlanNode, PlanWarning, PortablePlan as Plan,
};
use culprit_model::sql::{clean_identifier, split_top_level_and as top_level_and};
use culprit_model::{
    CoverageInput, DateCastIndexUse, ParallelWorkerRows, ParallelWorkerUnit, PlanCoverageWording, PlanPolicy,
    PortablePlanRule, catalog_key, t,
};

mod assessment;
pub use assessment::{PlanAssessment, assess_in, assess_recorded_in};
mod catalog;
mod conversions;
mod growth;
mod index;
mod index_parent;
pub use index_parent::original_indexed_view_input;
mod parallelism;
mod parameters;
pub mod predicates;
mod query;
mod relational_inputs;
mod relational_loops;
pub use culprit_model::plan::{PlanRunContext, PlanRunTimes};
mod statistics;

pub use catalog::{
    CHANGED_SINCE_CAPTURE, COST_THRESHOLD, DATABASE_MAXDOP, LIMIT_ROWS, SERVER_MAXDOP, TABLE_GONE, TABLE_INDEXES,
    catalog_table_matches,
};
use catalog::{table_indexes, updates_statistics};
pub use conversions::{ConversionEffect, ConversionEvidence, conversion_evidence_in};
pub use culprit_model::plan::{CatalogColumn, CatalogIndex, CatalogTable};
use index::*;
use parallelism::*;
pub(crate) use parameters::{LookupReadComparison, lookup_read_comparison};
pub use parameters::{RetainedParameterMechanism, retained_parameter_mechanism_in};
use predicates::*;
pub use predicates::{MismatchAdvice, converts_column, current_conversions, mismatch_fix};
use query::*;
use statistics::*;
pub use statistics::{StaleIndexStatistics, stale_index_statistics_detail, stale_index_statistics_in};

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
fn statistics_note() -> String {
    t!("insight.note.statistics_maintenance")
}

/// The portable plan and the policy supplied by its admitted owner.
#[derive(Clone, Copy)]
pub struct PlanInput<'a> {
    plan: &'a Plan,
    policy: PlanPolicy,
}

impl<'a> PlanInput<'a> {
    pub fn for_policy(plan: &'a Plan, policy: PlanPolicy) -> Self {
        debug_assert_eq!(&plan.engine, policy.id);
        Self { plan, policy }
    }

    pub(crate) fn pair(a: &'a Plan, b: &'a Plan, [a_policy, b_policy]: [PlanPolicy; 2]) -> [Self; 2] {
        [Self::for_policy(a, a_policy), Self::for_policy(b, b_policy)]
    }

    pub fn wire(self) -> &'a Plan {
        self.plan
    }

    pub fn id(self) -> EngineId {
        self.plan.engine.clone()
    }

    fn engine(self) -> EngineId {
        self.id()
    }

    pub fn policy(self) -> PlanPolicy {
        self.policy
    }

    pub(crate) fn label(self) -> &'static str {
        self.policy().label()
    }

    pub(super) fn dialect(self) -> &'static dyn culprit_model::dialect::Dialect {
        self.policy().dialect()
    }

    pub(super) fn qualified(self, table: &culprit_model::plan::PlanRelationName) -> Option<String> {
        qualified_relation(self.dialect(), table)
    }

    pub fn estimated_work_threshold(self) -> Option<f64> {
        self.policy().plan_work_threshold(self.wire().cost_input())
    }

    pub fn grammar(self) -> &'static culprit_model::dialect::GrammarProfile {
        self.policy().grammar()
    }

    pub fn does_real_work(self) -> bool {
        culprit_model::plan::does_real_work_for(self.wire(), || self.estimated_work_threshold())
    }

    pub fn uncosted_steps(self) -> Vec<&'a PlanNode> {
        self.wire().uncosted_steps_for(|| self.policy().has_uncosted_plan_sort_and_temp_steps())
    }

    pub fn states_shares(self) -> bool {
        self.wire().weighed() && self.does_real_work() && self.uncosted_steps().is_empty()
    }

    pub fn step_share(self, node: &PlanNode) -> Option<f64> {
        let plan = self.wire();
        (self.states_shares() && node.self_cost > 0.0 && plan.guess(node).is_none()).then(|| plan.cost_share(node))
    }

    pub fn is_system_object(self, object: &str) -> bool {
        self.policy().is_system_object(object)
    }

    fn nested_loop_inference(self) -> bool {
        self.policy().nested_loop_conditions_support_cross_join_inference()
    }

    fn infer_unqualified_catalog_objects(self) -> bool {
        self.policy().infer_unqualified_catalog_objects()
    }

    fn date_cast_index_use(self) -> DateCastIndexUse {
        self.policy().date_cast_index_use()
    }

    fn coverage_wording(self) -> PlanCoverageWording {
        self.policy().coverage_wording()
    }

    fn parallel_worker_rows(self) -> Option<ParallelWorkerRows> {
        self.policy().parallel_worker_rows()
    }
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
        let note = t!("core.redact.plan.scan_context");
        regenerated.note =
            Some(regenerated.note.take().map_or_else(|| note.clone(), |existing| format!("{existing} {note}")));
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
                insight.fix = t!("core.redact.plan.index_context");
            }
            insight.verify = t!("core.redact.plan.verify_context");
        }
    }
}

fn annotation_for(input: PlanInput<'_>) -> PlanInsights {
    PlanInsights { scan_context: Some(false), items: insights_in(input), note: coverage_note_in(input) }
}

/// Whether a plan builds or changes the schema rather than answering a query: a CREATE, ALTER or DROP (an index build
/// reads and sorts the whole table because that is its work), or SQL Server's own statement for an index build, `insert
/// [t] select * from [t]` into an Index Insert. No rule reads advice from it: an index for its sort, statistics on the
/// column it indexes.
pub fn changes_schema(plan: &Plan) -> bool {
    let statement = plan.statement.as_deref().unwrap_or_default().trim_start().to_ascii_lowercase();
    let first = statement.split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or_default();
    if matches!(first, "create" | "alter" | "drop" | "truncate" | "reindex" | "cluster" | "vacuum" | "analyze") {
        return true;
    }
    // `insert [s].[t] select * from [s].[t]`, as SQL Server writes it (lower case, bracketed): the same table into
    // itself, through a modify operator at the root.
    let written = plan.statement.as_deref().unwrap_or_default().trim();
    let words: Vec<&str> = written.split_whitespace().collect();
    plan.root.kind == NodeKind::Modify
        && written == written.to_ascii_lowercase()
        && matches!(words.as_slice(), ["insert", into, "select", "*", "from", from] if into == from && into.starts_with('['))
}

/// Transitional saved entry retained for callers still moving to checked inputs.
#[doc(hidden)]
pub fn coverage_note_in(input: PlanInput<'_>) -> Option<String> {
    let plan = input.wire();
    if plan.kind != PlanKind::Actual && (plan.kind == PlanKind::Generic || plan.facts().generic_plan_reason.is_some()) {
        let key = input.coverage_wording().generic_override.unwrap_or(catalog_key!("insight.note.generic"));
        return Some(render_plan_key(key));
    }
    if updates_statistics(plan) {
        return Some(statistics_note());
    }
    if changes_schema(plan) {
        return Some(t!("insight.note.changes_schema"));
    }
    let coverage = CoverageInput {
        observed_actuals: has_actuals(plan),
        flavor: plan.facts().flavor.as_deref(),
        version: plan.facts().server_version.as_deref(),
    };
    input.coverage_wording().regular_note(coverage).map(render_plan_key)
}

pub(crate) fn render_plan_key(key: culprit_model::i18n::CatalogKey<'static>) -> String {
    culprit_model::i18n::t(key, &[])
}

fn has_actuals(plan: &Plan) -> bool {
    plan.kind == PlanKind::Actual || plan.nodes().iter().any(|n| n.act_rows.is_some())
}

/// Transitional saved entry retained for callers still moving to checked inputs.
#[doc(hidden)]
pub fn insights_in(input: PlanInput<'_>) -> Vec<PlanInsight> {
    let plan = input.wire();
    if changes_schema(plan) || updates_statistics(plan) {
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
        parameters::context,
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
                insight.fix = t!("insight.table_gone.fix", table = table);
                insight.fix_sql = None;
                insight.verify = t!("insight.table_gone.verify");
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
    fn work_sentence(&self, impact: f64, nodes: &[u32]) -> Option<String> {
        self.states_share(nodes).then(|| t!("insight.work_share", share = format::percent(impact)))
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
    title: String,
    detail: String,
    fix: String,
    fix_message: Option<culprit_model::i18n::Message>,
    fix_sql: Option<culprit_model::AdviceSql>,
    verify: String,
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
            title: String::new(),
            detail: String::new(),
            fix: String::new(),
            fix_message: None,
            fix_sql: None,
            verify: String::new(),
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
            title: self.title,
            detail: self.detail,
            fix: self.fix,
            fix_message: self.fix_message,
            fix_sql: self.fix_sql,
            verify: self.verify,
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
    let fed = root.children.first().filter(|_| root.kind == NodeKind::Modify).map_or(0.0, |c| c.est_rows);
    let expected = root.est_rows.max(fed).max(1.0);
    let reads = runs.and_then(|runs| runs.reads_per_execution);
    let rows = runs.and_then(|runs| runs.rows_handled_per_execution);
    let mean = runs.and_then(|runs| runs.times.as_ref()).map(|times| times.mean_time_ms);
    if let Some(rows) =
        rows.filter(|rows| *rows >= expected * MISESTIMATE_FACTOR && *rows >= culprit_model::plan::MISESTIMATE_MIN_ROWS)
    {
        return CheapPlanRuns::MoreRows { expected, rows };
    }
    if let Some(reads) = reads.filter(|reads| *reads > LOOKUP_PAGES_PER_ROW * rows.unwrap_or(expected).max(1.0)) {
        return CheapPlanRuns::MoreReads { reads };
    }
    if let Some(id) = scan {
        return CheapPlanRuns::ScansTable(id);
    }
    if let Some(ms) = mean.filter(|ms| *ms >= MATERIAL_MS) {
        return CheapPlanRuns::Slow(ms);
    }
    if runs.is_some() && (reads.is_none() || rows.is_none()) { CheapPlanRuns::Unmeasured } else { CheapPlanRuns::Cheap }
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

/// A scoped native leaf can interpret only evidence belonging to its plan's owner.
fn owns_native_evidence(
    input: PlanInput<'_>,
    evidence: &impl culprit_model::EngineOwners<culprit_model::EngineId>,
) -> bool {
    culprit_model::OwnerVisitor::walk(evidence, &mut |id| *id == input.engine()).is_ok()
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

/// `shop.orders` → "shop.orders"; falls back to the operator name.
fn what_for_grammar(policy: PlanPolicy, n: &PlanNode) -> String {
    actionable_object_for_grammar(policy, n).unwrap_or_else(|| n.op.clone())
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
    if yes { "true" } else { "false" }
}

/// Row counts read as whole rows once they're past a handful (14, not 14.0); averages below 10 keep a decimal.
fn rows_text(n: f64) -> String {
    if n >= 10.0 { format::count(n.round()) } else { format::count((n * 10.0).round() / 10.0) }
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

pub(super) fn qualified_relation(
    dialect: &dyn culprit_model::dialect::Dialect,
    name: &culprit_model::plan::PlanRelationName,
) -> Option<String> {
    let schema = name.schema.as_ref()?.as_str();
    let relation = name.relation.as_str();
    match &name.catalog {
        Some(catalog) => dialect.qualified(&[catalog.as_str(), schema, relation]).ok(),
        None => dialect.qualified(&[schema, relation]).ok(),
    }
}

fn table_leaf(table: &str) -> String {
    culprit_model::sql::identifier_parts(table)
        .and_then(|mut parts| parts.pop())
        .unwrap_or_else(|| clean_identifier(table))
}

/// A native classification can establish kind. A variable/temporary-shaped identifier without classification can
/// only withhold advice that requires a persistent table; it cannot establish a local table variable or TVP.
pub fn relational_input_kind(n: &PlanNode) -> Option<culprit_model::plan::RelationalInputKind> {
    n.facts().relational_input.map(|input| input.qualified_kind()).or_else(|| {
        n.names
            .relation
            .as_ref()
            .map(|relation| relation.relation.as_str().to_owned())
            .or_else(|| n.object.as_deref().map(table_leaf))
            .filter(|name| name.starts_with(['@', '#']))
            .map(|_| culprit_model::plan::RelationalInputKind::Unknown)
    })
}

/// Node prop (SQL Server): a Parallelism exchange wrote its buffers to tempdb. That resolves a deadlock between parallel
/// threads (an order-preserving exchange fed unevenly); it isn't a sort or hash short of memory.
pub const EXCHANGE_SPILL: &str = "ExchangeSpill";

/// A spill smaller than this is at most Low: it costs little next to the work around it.
const SPILL_MATERIAL_BYTES: f64 = 1024.0 * 1024.0;

/// An index the engine builds for itself on every run of a statement because none fits (SQLite's `AUTOMATIC COVERING
/// INDEX ON t(x)`): its own verdict on what's missing, read once here for the plan insight and the index advisor.
#[derive(Clone, Debug, PartialEq)]
pub struct EngineBuiltIndex {
    /// The plan step that builds it.
    pub node: u32,
    /// The table, with any alias the plan used resolved to it.
    pub table: String,
    pub keys: Vec<String>,
}

/// Every index `plan` builds for itself on a table; none on engines that don't. One SQLite builds on a common table
/// expression or a subquery it materialized (`MATERIALIZE recent`, `CO-ROUTINE x`, `(subquery-1)`) is on rows that
/// exist only while the statement runs: no index can be created on them, so it isn't listed.
pub fn engine_built_indexes(plan: &Plan) -> Vec<EngineBuiltIndex> {
    let nodes = plan.nodes();
    let transient: Vec<String> = nodes
        .iter()
        .filter_map(|n| {
            let detail = n.detail.as_deref()?.trim();
            let upper = detail.to_ascii_uppercase();
            let rest = ["MATERIALIZE ", "CO-ROUTINE "]
                .iter()
                .find_map(|w| upper.starts_with(w).then(|| &detail[w.len()..]))?;
            Some(rest.split_whitespace().next()?.trim_matches(|c| c == '"' || c == '`').to_ascii_lowercase())
        })
        .collect();
    nodes
        .into_iter()
        .filter_map(|n| {
            let facts = n.facts();
            let built = facts.automatic_index.as_ref()?;
            let table = n.object.clone().unwrap_or_else(|| built.table.clone());
            let leaf = n
                .names
                .relation
                .as_ref()
                .map(|relation| relation.relation.as_str().to_ascii_lowercase())
                .unwrap_or_else(|| table_leaf(&table).to_ascii_lowercase());
            if table.trim_start().starts_with('(') || transient.contains(&leaf) {
                return None;
            }
            let keys = built.columns.clone();
            Some(EngineBuiltIndex { node: n.id, table, keys })
        })
        .collect()
}

pub(crate) fn with_owner<
    F: culprit_model::plan::NativePlanFacts,
    E: culprit_model::EngineOwners<EngineId> + 'static,
>(
    wire: &culprit_model::plan::PlanWire<F>,
    owner: &culprit_model::plan::PlanRegistration<F, E>,
    context: &culprit_model::plan::PlanViewContext<'_>,
    recorded: Option<&PlanInsights>,
) -> culprit_model::Result<PlanInsights> {
    let input = PlanInput::for_policy(wire.portable(), *owner.policy);
    let mut insights = annotation_for(input);
    if !changes_schema(wire)
        && !updates_statistics(wire)
        && let Some(hooks) = owner.hooks
    {
        let contribution =
            culprit_model::plan::ContributionInput { plan: wire.portable(), policy: owner.policy, context };
        (hooks.insights)(contribution, wire.native(), &mut insights.items)?;
    }
    for insight in &mut insights.items {
        if let Some(table) = table_gone_label(wire, insight, *owner.policy) {
            insight.fix = t!("insight.table_gone.fix", table = table);
            insight.fix_sql = None;
            insight.verify = t!("insight.table_gone.verify");
        }
    }
    if let Some(recorded) = recorded {
        restrict_recorded(&mut insights, recorded);
    }
    insights.items.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.impact.total_cmp(&a.impact)));
    Ok(insights)
}
