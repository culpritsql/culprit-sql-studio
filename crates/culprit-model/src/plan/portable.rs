//! Plan display, normalized evidence, and tree operations shared by codecs.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    EngineId, PlanJoinKind, PlanNodeNames, PlanRelationName, PlanRuleId, Properties, Severity, SqlIdent, format,
};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum PlanKind {
    /// The server recorded a physical plan for a request without proving that its steps executed.
    Compiled,
    Estimated,
    Generic,
    Actual,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum NodeKind {
    Scan,
    Seek,
    Lookup,
    Join,
    Sort,
    Aggregate,
    Spool,
    Parallelism,
    Modify,
    Compute,
    Other,
}

impl NodeKind {
    /// What a shared plan calls a step whose engine declares no name for it.
    /// These identifiers predate the lower-case node kind used on the plan wire.
    pub const fn public_operator(self) -> &'static str {
        match self {
            Self::Scan => "Scan",
            Self::Seek => "Seek",
            Self::Lookup => "Lookup",
            Self::Join => "Join",
            Self::Sort => "Sort",
            Self::Aggregate => "Aggregate",
            Self::Spool => "Spool",
            Self::Parallelism => "Parallelism",
            Self::Modify => "Modify",
            Self::Compute => "Compute",
            Self::Other => "Other",
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum PlanWarning {
    ImplicitConversion,
    Spill,
    NoJoinPredicate,
    MissingStatistics,
    MemoryGrant,
    Misestimate,
    ResidualPredicate,
}

impl PlanWarning {
    /// The warning's label, in the current language.
    pub fn label(self) -> String {
        match self {
            PlanWarning::ImplicitConversion => crate::t!("core.plan.warning.implicit_conversion"),
            PlanWarning::Spill => crate::t!("core.plan.warning.spill"),
            PlanWarning::NoJoinPredicate => crate::t!("core.plan.warning.no_join_predicate"),
            PlanWarning::MissingStatistics => crate::t!("core.plan.warning.missing_statistics"),
            PlanWarning::MemoryGrant => crate::t!("core.plan.warning.memory_grant"),
            PlanWarning::Misestimate => crate::t!("core.plan.warning.misestimate"),
            PlanWarning::ResidualPredicate => crate::t!("core.plan.warning.residual_predicate"),
        }
    }

    /// Its name inside a sentence ("No longer: spills to disk"), where [`PlanWarning::label`] stands alone.
    pub fn phrase(self) -> String {
        match self {
            PlanWarning::ImplicitConversion => crate::t!("core.plan.warning_phrase.implicit_conversion"),
            PlanWarning::Spill => crate::t!("core.plan.warning_phrase.spill"),
            PlanWarning::NoJoinPredicate => crate::t!("core.plan.warning_phrase.no_join_predicate"),
            PlanWarning::MissingStatistics => crate::t!("core.plan.warning_phrase.missing_statistics"),
            PlanWarning::MemoryGrant => crate::t!("core.plan.warning_phrase.memory_grant"),
            PlanWarning::Misestimate => crate::t!("core.plan.warning_phrase.misestimate"),
            PlanWarning::ResidualPredicate => crate::t!("core.plan.warning_phrase.residual_predicate"),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanNode {
    pub id: u32,
    #[serde(default, skip_serializing_if = "PlanNodeNames::is_empty")]
    #[ts(as = "Option<PlanNodeNames>", optional)]
    pub names: PlanNodeNames,
    pub op: String,
    pub kind: NodeKind,
    pub detail: Option<String>,
    pub object: Option<String>,
    pub index: Option<String>,
    pub seek_predicate: Option<String>,
    pub predicate: Option<String>,
    pub est_rows: f64,
    pub est_executions: f64,
    pub act_rows: Option<f64>,
    pub act_executions: Option<f64>,
    pub rows_read: Option<f64>,
    pub table_rows: Option<f64>,
    pub subtree_cost: f64,
    pub self_cost: f64,
    pub act_time_ms: Option<f64>,
    // CPU, reads, per-thread rows and spills, when the plan carries runtime counters (actual plans, live progress).
    pub runtime: Option<super::NodeRuntime>,
    pub warnings: Vec<PlanWarning>,
    // What the engine's plan displays, for reading. No calculation reads it: the facts are what the plan is read by.
    pub props: Properties,
    // The calculation inputs the parser recorded and preparation refined. Each one it doesn't know is unknown.
    pub facts: super::PlanNodeFacts,
    #[cfg_attr(not(target_family = "wasm"), serde(deserialize_with = "deserialize_plan_children"))]
    pub children: Vec<PlanNode>,
}

// A debug JSON decode used 53,264 bytes per operator (11,760 in release), plus about
// 120 KiB for the innermost fields. Check at each descent so shallow plans use the caller's
// stack. A 512 KiB red zone leaves room for the next node and its facts; 8 MiB fits more
// than twice the measured cost even at serde_json's nesting limit (about 63 operators).
#[cfg(not(target_family = "wasm"))]
fn deserialize_plan_children<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Vec<PlanNode>, D::Error> {
    const RED_ZONE_BYTES: usize = 512 * 1024;
    stacker::maybe_grow(RED_ZONE_BYTES, super::DECODE_STACK_BYTES, || Vec::deserialize(input))
}

/// Plan prop a collector sets on a scan a run may never read: a partition a generic plan lists, pruned only when it
/// runs. Its table's size isn't what it reads.
pub const NOT_READ_IN_FULL: &str = "Partition Pruning";

/// Plan prop a collector sets when the rows a scan keeps are the planner's default guess (a parameter compared by range
/// or pattern in a generic plan), so the share kept says nothing.
pub const GUESSED_SELECTIVITY: &str = "Selectivity";

/// Plan prop the analysis sets on a scan whose statement's runs measured what its filter keeps (MySQL and MariaDB count
/// the rows a statement examines and returns): the share of the rows read the runs kept, a number from 0 to 1. What the
/// runs measured outweighs an estimate, and a fixed guess most of all ([`PlanNode::kept_share`]).
pub const MEASURED_KEPT: &str = "Share kept, as its runs measured";

/// An index pays off for a filter that keeps at most this share of the rows a scan reads. Above it, reading through the
/// index touches most of the table's pages anyway, so the scan is the right plan and the fix is to read less. Every
/// rule that suggests an index from a scan uses this bar.
pub const INDEX_KEEPS_AT_MOST: f64 = 0.1;

/// Tables of this many rows or more: reading one in full where a seek would do costs something. Under it, an index is
/// advice only where the statements that want one take real time, and a whole-table read is not said as what makes a
/// cheap plan's runs cost (`insights::whole_read_matters`). The bar every index advice for a table's reads uses.
pub const SCAN_ROWS: f64 = 10_000.0;

/// Actual rows at least this many times away from the estimate are a misestimate…
pub const MISESTIMATE_FACTOR: f64 = 10.0;
/// …once the larger of the two reaches this many rows: 3 rows instead of 40 changes no plan.
pub const MISESTIMATE_MIN_ROWS: f64 = 100.0;

/// Node prop: how many threads ran a parallel operator (SQL Server). Each thread runs it once, and the plan's estimate
/// counts that as one execution, so [`PlanNode::runs`] takes the extra threads off the measured executions.
pub const PARALLEL_THREADS: &str = "ParallelThreads";

/// Node prop: the kind of index an operator reads (`btree`, `brin`, `hash`…), from the catalog
/// (`culprit_core::analysis::plan_catalog::mark_snapshot_in`): a plan names the index, not what kind it is.
pub const INDEX_KIND: &str = "Index Kind";

/// Set on an operator whose scalar functions (`UserDefinedFunctions`) are all in its seek keys: they run once per
/// seek, not once per row.
pub const UDF_IN_SEEK_ONLY: &str = "UserDefinedFunctionsInSeekOnly";

impl PlanNode {
    /// Resolve an actionable catalog target under the engine policy admitted with this plan.
    pub fn advice_relation(&self, policy: &crate::PlanProfile) -> Option<&crate::PlanRelationName> {
        if policy.advises_parent_for(self.facts.table_kind.as_deref()) {
            self.names.partition_parent.as_ref()
        } else {
            self.names.relation.as_ref()
        }
    }

    /// Join children in access order, only when this direct lookup identifies its source index.
    pub fn direct_index_lookup(&self) -> Option<(&Self, &Self)> {
        let [access, lookup] = self.children.as_slice() else { return None };
        if self.kind != NodeKind::Join {
            return None;
        }
        lookup.lookup_index_from(access)?;
        Some((access, lookup))
    }

    /// Only typed access on the lookup's own relation can identify an index worth covering.
    pub fn lookup_index_from<'a>(&self, access: &'a Self) -> Option<&'a crate::SqlIdent> {
        (self.kind == NodeKind::Lookup
            && self.id != access.id
            && matches!(access.kind, NodeKind::Scan | NodeKind::Seek)
            && self.names.same_relation_binding(&access.names))
        .then_some(access.names.index.as_ref())
        .flatten()
    }

    /// Use the native proof and the decoded identity together. An intermediate
    /// row set still has an index and keys, but no permanent replacement.
    pub fn automatic_index_target(&self) -> Option<(&crate::PlanRelationName, &[String])> {
        let index = self.facts.automatic_index.as_ref().filter(|index| index.on_catalog_table == Some(true))?;
        let relation = self.names.relation.as_ref()?;
        if relation.catalog.is_some() && relation.schema.is_none() {
            return None;
        }
        Some((relation, &index.columns))
    }

    pub fn facts(&self) -> &super::PlanNodeFacts {
        &self.facts
    }

    pub fn facts_mut(&mut self) -> &mut super::PlanNodeFacts {
        &mut self.facts
    }
    pub fn walk<'a>(&'a self, out: &mut Vec<&'a PlanNode>) {
        out.extend(self.preorder());
    }

    pub(super) fn preorder(&self) -> impl Iterator<Item = &PlanNode> {
        let mut pending = vec![self];
        std::iter::from_fn(move || {
            let node = pending.pop()?;
            pending.extend(node.children.iter().rev());
            Some(node)
        })
    }

    /// Whether this step or one below it passes the test.
    pub fn any(&self, test: &impl Fn(&PlanNode) -> bool) -> bool {
        self.preorder().any(test)
    }

    /// The rows the plan estimates for one run, or `None` where it states none.
    pub fn stated_rows(&self) -> Option<f64> {
        (!self.facts.estimated_rows_unavailable).then_some(self.est_rows)
    }

    /// The same across all estimated executions.
    pub fn stated_rows_total(&self) -> Option<f64> {
        self.stated_rows().map(|_| self.est_rows_total())
    }

    /// A codec's estimate for one run. Without one, the zero that is stored must not read as "no rows".
    pub fn set_stated_rows(&mut self, rows: Option<f64>) {
        self.est_rows = rows.unwrap_or(0.0);
        self.facts.estimated_rows_unavailable = rows.is_none();
    }

    /// Estimated rows across all estimated executions of the operator. Compare actual rows with
    /// [`PlanNode::est_rows_for_runs`], which scales the estimate to the executions that happened.
    pub fn est_rows_total(&self) -> f64 {
        self.est_rows * self.est_executions.max(1.0)
    }

    /// Rows this operator hands to its parent across all its runs: measured, or else estimated.
    pub fn rows_out(&self) -> f64 {
        self.act_rows.unwrap_or_else(|| self.est_rows_total())
    }

    /// Whether the plan has the rows and the runs of this operator from a real execution. A saved plan can claim to be an
    /// actual one without them.
    pub fn has_run(&self) -> bool {
        // PostgreSQL gives the rows of one run on average, so all of them together can be a fraction.
        self.act_rows.is_some_and(|rows| rows.is_finite() && rows >= 0.0)
            && self.act_executions.is_some_and(|runs| crate::native_counters::is_unrounded_count(runs) && runs >= 1.0)
    }

    /// How many times the operator ran, counted the way its estimate counts executions: measured when the plan has
    /// actual counts (0 when it never ran; a parallel operator that ran once on each thread counts once), else as
    /// estimated.
    pub fn runs(&self) -> f64 {
        match self.act_executions {
            Some(runs) if runs <= 0.0 => 0.0,
            Some(runs) => {
                let threads = self.facts().parallel_threads.unwrap_or(1).max(1) as f64;
                (runs - (threads - 1.0)).max(1.0)
            }
            None => self.est_executions.max(1.0),
        }
    }

    /// The estimate for the executions that happened: rows per execution as estimated, times the times it actually
    /// ran. The number comparable to `act_rows`: the inner side of a nested loop estimated right per seek isn't blamed
    /// for an outer side that returned more rows than expected. Without actual counts, the same as `est_rows_total`.
    pub fn est_rows_for_runs(&self) -> f64 {
        match self.act_executions {
            Some(_) => self.est_rows * self.runs(),
            None => self.est_rows_total(),
        }
    }

    /// The same, or `None` where the plan states no estimate.
    pub fn stated_rows_for_runs(&self) -> Option<f64> {
        self.stated_rows().map(|_| self.est_rows_for_runs())
    }

    /// The share of the rows this operator read that it kept, from actual counts when the plan has them, else from
    /// estimates: MySQL's and MariaDB's own share (`filtered`), or the rows estimated against the rows read. None when
    /// the plan doesn't say how many rows it read, or when the share is the optimizer's default guess.
    pub fn kept_share(&self) -> Option<f64> {
        // What the statement's runs measured, where the analysis put it on the scan ([`MEASURED_KEPT`]).
        if self.act_rows.is_none()
            && let Some(kept) = self.facts().measured_kept_share.and_then(super::facts::fraction)
        {
            return Some(kept.clamp(0.0, 1.0));
        }
        // A default guess for a parameter compared by range or pattern isn't a share anything can be judged on.
        if self.facts().selectivity_guess.is_some() {
            return None;
        }
        // MySQL estimates the share its condition keeps of each scan; one of its fixed guesses says nothing.
        if self.act_rows.is_none()
            && let Some(filtered) = self.facts().estimated_filtered_percent.and_then(super::facts::percentage)
        {
            let conditions = self.predicate.as_deref().map_or(1, condition_count);
            return (!fixed_filtered_guess(filtered, conditions)).then_some((filtered / 100.0).clamp(0.0, 1.0));
        }
        if self.act_rows.is_none() && self.facts().estimated_rows_unavailable {
            return None;
        }
        let kept = self.rows_out();
        let read = self.rows_read_total()?;
        (read > 0.0).then(|| (kept / read).min(1.0))
    }

    /// Rows this operator read over its runs: what the engine reports, else, for a scan that reads its table in full,
    /// the table's rows for every run. None when neither is known, or when the collector marked the scan as one a run
    /// may never read ([`NOT_READ_IN_FULL`]: a partition a generic plan lists but a run would prune).
    pub fn rows_read_total(&self) -> Option<f64> {
        self.rows_read.or_else(|| {
            (self.kind == NodeKind::Scan && self.facts().partition_pruning.is_none())
                .then(|| self.table_rows.map(|t| t * self.runs()))
                .flatten()
        })
    }

    /// Rows this operator read ([`PlanNode::rows_read_total`]), or what it returned if nobody knows them.
    pub fn rows_read_or_out(&self) -> f64 {
        self.rows_read_total().unwrap_or_else(|| self.rows_out())
    }

    /// Whether the operator reads its whole table on each run: a scan of a table, unless the collector marked it as one
    /// a run may never read ([`NOT_READ_IN_FULL`]) or the plan's own estimate of the rows it reads is under half the
    /// table's (a scan under a TOP or a LIMIT that stops at its first rows, in index order).
    pub fn reads_table_whole(&self) -> bool {
        if self.kind != NodeKind::Scan || self.object.is_none() || self.facts().partition_pruning.is_some() {
            return false;
        }
        match (self.rows_read, self.table_rows) {
            (Some(read), Some(table)) if table > 0.0 => read >= 0.5 * table * self.runs(),
            _ => true,
        }
    }

    /// Whether the operator reads a BRIN index, by the catalog's mark ([`INDEX_KIND`]).
    pub fn reads_brin(&self) -> bool {
        self.facts().index_method.as_ref().is_some_and(|k| k.eq_ignore_ascii_case("brin"))
    }

    /// How far off the estimate was for the executions that happened, as a factor ≥ 1, signed: positive means more
    /// rows than estimated. None without actual rows, or when the operator never ran (nothing to compare).
    ///
    /// PostgreSQL's BitmapAnd and BitmapOr combine bitmaps and count no rows: they always report 0 actual, which is no
    /// measurement.
    ///
    /// A bitmap scan of a BRIN index reports page ranges' worth of rows, not rows: no measurement either.
    pub fn misestimate(&self) -> Option<f64> {
        if self.facts().estimated_rows_unavailable {
            return None;
        }
        let actual = self.act_rows?;
        if self.act_executions.is_some_and(|runs| runs <= 0.0)
            || self.facts.bitmap_operation.is_some()
            || (self.op == "Bitmap Index Scan" && self.reads_brin())
        {
            return None;
        }
        let estimated = self.est_rows_for_runs().max(1.0);
        let actual = actual.max(1.0);
        Some(if actual >= estimated { actual / estimated } else { -(estimated / actual) })
    }

    pub fn has_unique_node_ids(&self) -> bool {
        fn visit(node: &PlanNode, ids: &mut std::collections::BTreeSet<u32>) -> bool {
            ids.insert(node.id) && node.children.iter().all(|child| visit(child, ids))
        }
        visit(self, &mut std::collections::BTreeSet::new())
    }

    /// The operators at or below this one whose actual rows are [`MISESTIMATE_FACTOR`] or more away from the estimate
    /// for the runs that happened, as (node id, signed factor). Fewer rows than estimated is no evidence where the
    /// operator may have been stopped early, because its estimate is for a full run: below a Limit or Top, on the inner
    /// side of a nested-loop semi or anti join (it stops at the first match), on either input of a merge join (it stops
    /// when the other runs out) and in a subquery (EXISTS stops at its first row); a sort or hash build between them
    /// reads its input to the end. Nor is it where SQL Server pushed a hash join's bitmap into a scan (`PROBE(…)`): the
    /// estimates of the scan and of what passes its rows on leave the bitmap out. The one rule behind the Misestimate
    /// warning on every engine and the misestimate insight.
    pub fn misestimates(&self) -> Vec<(u32, f64)> {
        // Every result is attributed by NodeId. Duplicate identities cannot lend one operator's factor to
        // another operator or mark its accurate counters as a native mismatch.
        if !self.has_unique_node_ids() {
            return Vec::new();
        }
        fn probed(n: &PlanNode) -> bool {
            n.predicate.as_deref().is_some_and(|p| p.contains("PROBE(")) || n.children.iter().any(probed)
        }
        fn visit(n: &PlanNode, stopped: bool, out: &mut Vec<(u32, f64)>) {
            if let Some(factor) = n.misestimate() {
                let larger = n.act_rows.unwrap_or(0.0).max(n.est_rows_for_runs());
                let explained = factor < 0.0 && (stopped || probed(n));
                if factor.abs() >= MISESTIMATE_FACTOR && larger >= MISESTIMATE_MIN_ROWS && !explained {
                    out.push((n.id, factor));
                }
            }
            let op = n.op.to_ascii_lowercase();
            let limits = op == "top" || op.starts_with("limit");
            let semi = op.starts_with("nested loop")
                && matches!(n.facts.join_kind, Some(PlanJoinKind::Semi | PlanJoinKind::Anti));
            let last = n.children.len().saturating_sub(1);
            for (i, child) in n.children.iter().enumerate() {
                let subquery = matches!(
                    child.facts().parent_relationship.as_ref(),
                    Some(super::PlanParentRelationship::SubPlan | super::PlanParentRelationship::InitPlan)
                );
                // A hash join builds its first input (SQL Server) or its Hash child (PostgreSQL, MySQL) in full.
                let reads_to_the_end = n.kind == NodeKind::Sort || op == "hash" || (op == "hash match" && i == 0);
                let child_stopped = if subquery || limits || op.contains("merge join") || (semi && i == last && i > 0) {
                    true
                } else if reads_to_the_end {
                    false
                } else {
                    stopped
                };
                visit(child, child_stopped, out);
            }
        }
        let mut out = Vec::new();
        visit(self, false, &mut out);
        out
    }

    /// Set the Misestimate warning on exactly the operators [`PlanNode::misestimates`] finds. Every plan reader calls
    /// this once the tree is built.
    pub fn flag_misestimates(&mut self) {
        fn mark(n: &mut PlanNode, ids: &[u32]) {
            n.warnings.retain(|w| *w != PlanWarning::Misestimate);
            if ids.contains(&n.id) {
                n.warnings.push(PlanWarning::Misestimate);
            }
            n.children.iter_mut().for_each(|c| mark(c, ids));
        }
        let ids: Vec<u32> = self.misestimates().into_iter().map(|(id, _)| id).collect();
        mark(self, &ids);
    }
}

/// How a step's cost rests on a default guess for a parameter ([`PortablePlan::guess`]).
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum Guess {
    /// The step, or a step below it, was planned on the guess: the rows it works on are the guess.
    Rows,
    /// A loop runs the step once for each row of an input planned on the guess: how many times it runs is the guess.
    Runs,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(deny_unknown_fields)]
pub struct PlanIndexHint {
    pub target: Option<PlanRelationName>,
    pub equality: Vec<SqlIdent>,
    pub inequality: Vec<SqlIdent>,
    pub include: Vec<SqlIdent>,
    pub impact_pct: f64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate, attachment = Self::attachment_owner)]
pub struct PortablePlan {
    pub engine: EngineId,
    pub kind: PlanKind,
    pub statement: Option<String>,
    pub total_cost: f64,
    pub root: PlanNode,
    pub warnings: Vec<PlanWarning>,
    pub index_hints: Vec<PlanIndexHint>,
    // What the engine's plan displays, for reading; the facts are what the plan is read by.
    pub props: Properties,
    pub facts: super::PlanFacts,
    // Immutable native text is shared across prepared, replay and collected pictures. JSON remains a string.
    #[engine_owners(ignore = "opaque native plan text is interpreted only by an admitted codec")]
    pub raw: Option<std::sync::Arc<str>>,
    // Structural observations, with catalog and workload context when attached to a scan. Recomputed when a saved
    // report is read; absent until computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub insights: Option<PlanInsights>,
    // A current analysis projection, never trusted from saved/imported JSON.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "super::view::output")]
    #[ts(as = "Option<super::view::PlanView>", optional)]
    pub view: Option<super::view::PlanView>,
}

/// Standalone plan imports reserve room within serde_json's nesting limit for the enclosing report and node facts.
/// Live and saved model values use the separate typed owner depth budget.
pub const MAX_PLAN_DEPTH: usize = 56;

/// A standalone import nested deeper than [`MAX_PLAN_DEPTH`].
pub fn too_deep() -> crate::Error {
    crate::Error::invalid(crate::t!("core.plan.too_deep", depth = format::digits(MAX_PLAN_DEPTH.to_string())))
}

impl PortablePlan {
    fn attachment_owner(&self) -> EngineId {
        self.engine.clone()
    }

    /// Estimated bytes per row returned by the top operator.
    pub fn output_row_bytes(&self) -> Option<f64> {
        self.root.facts().estimated_row_bytes.filter(|width| width.is_finite() && *width > 0.0)
    }

    pub fn render_recorded_messages(&mut self) {
        if let Some(source) = self.facts.sample_source {
            self.props.insert("Sample".into(), source.sentence());
        }
    }

    pub fn clear_recorded_text(&mut self) {
        if self.facts.sample_source.is_some() {
            self.props.remove("Sample");
        }
    }

    /// How many steps deep the operator tree goes (the root alone is 1), counted without recursion.
    pub fn depth(&self) -> usize {
        self.depth_until(usize::MAX)
    }

    /// Each operator consumes one nominal owner level. The typed walk accounts for the operator's other fields.
    pub(crate) fn fits_owner_operator_budget(&self, remaining: u16) -> bool {
        let remaining = usize::from(remaining);
        self.depth_until(remaining + 1) <= remaining
    }

    // Keep an iterator per level. A wide operator does not allocate a stack entry for every child.
    fn depth_until(&self, stop_at: usize) -> usize {
        let mut levels = vec![std::slice::from_ref(&self.root).iter()];
        let mut deepest = 1;
        while let Some(level) = levels.last_mut() {
            let Some(node) = level.next() else {
                levels.pop();
                continue;
            };
            deepest = deepest.max(levels.len());
            if deepest == stop_at {
                break;
            }
            if !node.children.is_empty() {
                levels.push(node.children.iter());
            }
        }
        deepest
    }

    pub fn facts(&self) -> &super::PlanFacts {
        &self.facts
    }
    pub fn facts_mut(&mut self) -> &mut super::PlanFacts {
        &mut self.facts
    }
    pub fn nodes(&self) -> Vec<&PlanNode> {
        let mut out = Vec::new();
        self.root.walk(&mut out);
        out
    }

    pub fn has_warning(&self, warning: PlanWarning) -> bool {
        self.warnings.contains(&warning) || self.nodes().iter().any(|n| n.warnings.contains(&warning))
    }

    /// The step with the largest share of the plan's cost: where the plan spends most of its effort. `None` when no
    /// step carries a cost (SQLite's plans have the access path only), so nothing is called the most expensive by
    /// accident. An exchange (PostgreSQL's Gather and Gather Merge, SQL Server's Parallelism) is never it: its cost is
    /// mostly the charge for passing each row between threads, not work on the data.
    pub fn hottest(&self) -> Option<&PlanNode> {
        if !self.weighed() {
            return None;
        }
        self.nodes()
            .into_iter()
            .filter(|n| n.kind != NodeKind::Parallelism)
            .max_by(|a, b| a.self_cost.total_cmp(&b.self_cost))
    }

    /// What operator shares are measured against. Usually the plan's cost, but under a Postgres `Limit` the children's
    /// costs assume they run to completion, so their self costs add up to more than the root's early-stop cost.
    pub fn cost_basis(&self) -> f64 {
        let own: f64 = self.nodes().iter().map(|n| n.self_cost).sum();
        [self.total_cost, self.root.subtree_cost, own].into_iter().fold(0.0, f64::max).max(f64::MIN_POSITIVE)
    }

    /// A step's share of the plan's cost, at most 1: its own cost over what the plan's costs add up to
    /// ([`PortablePlan::cost_basis`]), never over the root's alone, which under a PostgreSQL Limit is a
    /// fraction of what its children are costed at.
    pub fn cost_share(&self, node: &PlanNode) -> f64 {
        (node.self_cost / self.cost_basis()).clamp(0.0, 1.0)
    }

    /// How the cost of `node` rests on a default guess for a parameter ([`crate::GUESSED_SELECTIVITY`]), where it does:
    /// the step or one below it was planned on the guess (the rows it works on are the guess), or a loop runs it once for
    /// each row of an input planned on one (how many times it runs is the guess: the inner side of a nested loop over
    /// `= ANY($1)`, which the planner takes to hold 10 values). `None` where its cost rests on statistics.
    pub fn guess(&self, node: &PlanNode) -> Option<Guess> {
        self.guesses().into_iter().find(|(id, _)| *id == node.id).map(|(_, g)| g)
    }

    /// Whether any step of the plan was planned on a default guess for a parameter: then what the plan costs in all, and
    /// whether it is cheap, rests on that guess too.
    pub fn has_guess(&self) -> bool {
        self.nodes().iter().any(|n| n.facts().selectivity_guess.is_some())
    }

    /// Every step whose cost rests on a guess, with how ([`PortablePlan::guess`]).
    pub fn guesses(&self) -> Vec<(u32, Guess)> {
        // Planned on the guess: the step itself, or any step below it.
        fn mark(n: &PlanNode, planned: &mut Vec<u32>) -> bool {
            let mut any = n.facts().selectivity_guess.is_some();
            for child in &n.children {
                any |= mark(child, planned);
            }
            if any {
                planned.push(n.id);
            }
            any
        }
        fn visit(n: &PlanNode, repeated: bool, planned: &[u32], out: &mut Vec<(u32, Guess)>) {
            if planned.contains(&n.id) {
                out.push((n.id, Guess::Rows));
            } else if repeated {
                out.push((n.id, Guess::Runs));
            }
            let nested_loop = n.op.to_ascii_lowercase().starts_with("nested loop");
            let mut earlier_guessed = false;
            for (i, child) in n.children.iter().enumerate() {
                // An InitPlan (a CTE among them) runs once for the statement, whatever its parent repeats.
                let once = matches!(
                    child.facts().parent_relationship.as_ref(),
                    Some(super::PlanParentRelationship::InitPlan | super::PlanParentRelationship::Cte)
                );
                // A nested loop's later inputs run once for each row of the earlier ones; so does any input the plan
                // counts more runs for than its parent (a MySQL join's later tables, a correlated subplan).
                let per_row = !once && i > 0 && (nested_loop || child.est_executions > n.est_executions.max(1.0));
                visit(child, repeated || (per_row && earlier_guessed), planned, out);
                earlier_guessed |= planned.contains(&child.id);
            }
        }
        let mut planned = Vec::new();
        if !mark(&self.root, &mut planned) {
            return Vec::new();
        }
        let mut out = Vec::new();
        visit(&self.root, false, &planned, &mut out);
        out
    }

    /// The joins that the engine itself says have no predicate. A warning of the whole plan belongs to its first join.
    pub fn joins_without_predicate(&self) -> Vec<u32> {
        let nodes = self.nodes();
        let warned: Vec<u32> =
            nodes.iter().filter(|n| n.warnings.contains(&PlanWarning::NoJoinPredicate)).map(|n| n.id).collect();
        if warned.is_empty() && self.warnings.contains(&PlanWarning::NoJoinPredicate) {
            return nodes.iter().find(|n| n.kind == NodeKind::Join).map(|n| n.id).into_iter().collect();
        }
        warned
    }

    /// Steps doing work that carry no cost of their own in a plan that weighs its steps: MySQL and MariaDB put none on a
    /// filesort or an internal temporary table (nor on the grouping or de-duplication that uses one) unless they give a
    /// sort's cost. Beside one, a step's share of what the plan costs isn't its share of the statement's work. Only
    /// theirs: SQL Server and PostgreSQL cost every step, so a step whose own cost works out at nothing there (a Stream
    /// Aggregate whose subtree cost rounds to its input's, a Memoize) costs too little to matter, not nothing.
    pub fn uncosted_steps_for(&self, engine_has_uncosted_steps: impl FnOnce() -> bool) -> Vec<&PlanNode> {
        if !self.weighed() || !engine_has_uncosted_steps() {
            return Vec::new();
        }
        self.nodes()
            .into_iter()
            .filter(|n| {
                n.self_cost <= 0.0
                    && (matches!(n.kind, NodeKind::Sort | NodeKind::Aggregate | NodeKind::Spool)
                        || n.facts().temporary_table.is_some())
            })
            .collect()
    }

    /// Whether the plan weighs its steps with costs: what "share of the cost" and estimated rows mean on it.
    pub fn weighed(&self) -> bool {
        self.total_cost > 0.0 || self.nodes().iter().any(|n| n.self_cost > 0.0 || n.subtree_cost > 0.0)
    }

    /// Fill `self_cost` from subtree costs, for engines that only report cumulative cost.
    pub fn compute_self_costs(&mut self) {
        fn visit(node: &mut PlanNode) {
            let children: f64 = node.children.iter().map(|c| c.subtree_cost).sum();
            node.self_cost = (node.subtree_cost - children).max(0.0);
            node.children.iter_mut().for_each(visit);
        }
        visit(&mut self.root);
    }
}

/// What kind of change fixes a plan insight, for grouping and icons.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum InsightArea {
    /// An index would fix it.
    Index,
    /// The query text should change.
    Query,
    /// Row estimates are off: statistics.
    Statistics,
    /// Memory: grants, spills, work_mem.
    Memory,
    /// Parallelism.
    Parallelism,
    /// A server or database setting, or maintenance.
    Server,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanInsight {
    /// Stable rule id, e.g. `key-lookups`.
    pub rule: PlanRuleId,
    pub area: InsightArea,
    pub severity: Severity,
    /// Share of the plan's work at the operators involved, 0–1. The ranking key after severity.
    pub impact: f64,
    /// `impact` is a weight the rule gives for ranking, not a measured share of the plan's work: the optimizer
    /// stopped searching, a setting, a memory grant, a plan without a run time. It isn't shown as a share and doesn't
    /// raise the severity; the rule's floor and cap set it.
    pub fixed_weight: bool,
    /// Operators this is about; the first one is the one to show.
    pub nodes: Vec<u32>,
    /// One plain sentence.
    #[ts(as = "String")]
    pub title: crate::i18n::ReportText,
    /// Why it matters, with the plan's own numbers.
    #[ts(as = "String")]
    pub detail: crate::i18n::ReportText,
    /// What to change.
    #[ts(as = "String")]
    pub fix: crate::i18n::ReportText,
    /// Copy-ready SQL for the fix, when there is a statement to run. Culprit never runs it.
    #[ts(as = "Option<String>")]
    pub fix_sql: Option<crate::AdviceSql>,
    /// How to tell the fix worked.
    #[ts(as = "String")]
    pub verify: crate::i18n::ReportText,
    // The exact optimizer request: several requests can share a table/operator. Never infer keys from the node
    // or the human title. Kept last so ts-rs exports it with the existing final field on one line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub index_hint: Option<PlanIndexHint>,
    // Advice restricted or rewritten using a selected scan. Missing provenance is treated conservatively.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub scan_context: Option<bool>,
}

/// Insights for one plan plus what this plan can't tell (an estimated plan has no actual rows; MySQL keeps no memory
/// grants), shown next to an empty list so "nothing found" is honest.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Default, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanInsights {
    pub items: Vec<PlanInsight>,
    #[ts(as = "Option<String>")]
    pub note: Option<crate::i18n::ReportText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub scan_context: Option<bool>,
}

/// Minimum measured execution duration (milliseconds) for a plan or problem to count as material work.
pub const MATERIAL_MS: f64 = 10.0;

impl PortablePlan {
    /// The measured run time of the statement, if the plan has one. A zero counts only beside times of its steps.
    pub fn elapsed_ms(&self) -> Option<f64> {
        self.facts()
            .elapsed_ms
            .or_else(|| self.root.act_time_ms.filter(|_| self.kind == PlanKind::Actual))
            .filter(|ms| ms.is_finite() && *ms >= 0.0 && (*ms > 0.0 || super::actual::self_times(self).is_some()))
    }

    pub fn cost_input(&self) -> crate::PlanCostInput<'_> {
        let facts = self.facts();
        crate::PlanCostInput {
            flavor: facts.flavor.as_deref(),
            server_version: facts.server_version.as_deref(),
            has_row_cost_basis: facts.cost_basis.is_some(),
        }
    }
}

/// Whether the plan does real work: a measured run of at least [`MATERIAL_MS`], or, unmeasured, an estimated cost of at
/// least the supplied threshold.
pub fn does_real_work_for(plan: &PortablePlan, threshold: impl FnOnce() -> Option<f64>) -> bool {
    match plan.elapsed_ms() {
        Some(ms) => ms >= MATERIAL_MS,
        None => threshold().is_some_and(|threshold| plan.total_cost.max(plan.root.subtree_cost) >= threshold),
    }
}

/// Whether `filtered` (0–100) matches one of MySQL's fixed selectivity guesses for `conditions` ANDed predicates.
pub fn fixed_filtered_guess(filtered: f64, conditions: usize) -> bool {
    const GUESSES: [f64; 3] = [0.1, 1.0 / 9.0, 1.0 / 3.0];
    let mut products = vec![1.0];
    let mut all = Vec::new();
    for _ in 0..conditions.clamp(1, 3) {
        products = products.iter().flat_map(|p| GUESSES.iter().map(move |g| p * g)).collect();
        all.extend(products.iter().copied());
    }
    all.into_iter().any(|g| (g * 100.0 - filtered).abs() < 0.006)
}

/// How many conditions a filter ANDs together, for [`fixed_filtered_guess`].
pub fn condition_count(filter: &str) -> usize {
    crate::sql::split_top_level_and(filter).len().max(1)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod words {
    use super::*;

    // What each plan warning is called and why a plan is refused, word for word: they come from locales/en.json.
    #[test]
    fn warnings_and_refusals_read_in_english() {
        assert_eq!(
            [
                PlanWarning::ImplicitConversion,
                PlanWarning::Spill,
                PlanWarning::NoJoinPredicate,
                PlanWarning::MissingStatistics,
                PlanWarning::MemoryGrant,
                PlanWarning::Misestimate,
                PlanWarning::ResidualPredicate,
            ]
            .map(|w| w.label()),
            [
                "Implicit conversion",
                "Spills to disk",
                "No join predicate",
                "Missing statistics",
                "Memory grant issue",
                "Row estimate off",
                "Filters after reading",
            ]
        );
        assert_eq!(too_deep().message, "The plan nests its steps more than 56 deep, deeper than a saved scan can hold");
    }
}
