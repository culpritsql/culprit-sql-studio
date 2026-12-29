//! Why two plans of the same statement differ, in plain language: the conditions the optimizer saw (estimator version,
//! parameter values, statistics, memory, parallelism, plan kind) rather than the operators it picked. Works on plans
//! from every engine; each scenario only fires when both plans carry the evidence for it.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    insights::PlanInput,
    plan_diff::{PlanDiff, ratio_with_floor},
};
use culprit_model::format;
use culprit_model::plan::{
    JudgeSameInputs, NativeOperand, NodeKind, PlanKind, PlanNode, PlanWarning, PortablePlan as Plan, RuntimeInputs,
};
use culprit_model::t;

pub use culprit_model::plan::NativeRuntimeInputRelation;

/// Ephemeral native-parser evidence belongs to exactly these immutable plans. This is deliberately not a DTO.
pub struct NativeRuntimeInputPair<'a> {
    a: &'a Plan,
    b: &'a Plan,
    relation: NativeRuntimeInputRelation,
    judge_same: JudgeSameInputs,
}

impl<'a> NativeRuntimeInputPair<'a> {
    /// The engine compares the original native payloads of both runs. Detached JSON parameter flags are not a native
    /// comparison.
    pub fn new<F>(inputs: &RuntimeInputs<F>, a: NativeOperand<'a, F>, b: NativeOperand<'a, F>) -> Self {
        Self { a: a.0, b: b.0, relation: (inputs.compare)(a, b), judge_same: inputs.judge_same }
    }

    pub fn relation(&self) -> NativeRuntimeInputRelation {
        self.relation
    }

    fn runs_one_statement_with_the_same_inputs(&self) -> bool {
        self.relation == NativeRuntimeInputRelation::Same
            && self.a.engine == self.b.engine
            && [self.a, self.b].iter().all(|plan| plan.kind == PlanKind::Actual)
            && self.a.statement == self.b.statement
            && self.a.statement.as_deref().is_some_and(|text| !text.is_empty())
    }
}

/// Compare the native relation only when it belongs to these admitted plans.
pub fn compare_native_pair_in(
    pair: NativeRuntimeInputPair<'_>,
    a: PlanInput<'_>,
    b: PlanInput<'_>,
    name_a: &str,
    name_b: &str,
    catalogs: CompareCatalogs<'_>,
) -> culprit_model::Result<PlanDiff> {
    if !std::ptr::eq(pair.a, a.wire()) || !std::ptr::eq(pair.b, b.wire()) {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    Ok(compare_native_pair_for(pair, name_a, name_b, catalogs.for_pair(a, b)?, [a, b]))
}

pub(crate) fn compare_native_pair_for(
    pair: NativeRuntimeInputPair<'_>,
    name_a: &str,
    name_b: &str,
    catalogs: ScenarioCatalogs<'_>,
    [source_a, source_b]: [PlanInput<'_>; 2],
) -> PlanDiff {
    let mut diff = crate::plan_diff::redacted_diff(source_a, name_a, source_b, name_b, catalogs);
    append_native_scenario(&mut diff, &pair, name_a, name_b);
    diff
}

pub(crate) fn append_native_scenario(
    diff: &mut PlanDiff,
    pair: &NativeRuntimeInputPair<'_>,
    name_a: &str,
    name_b: &str,
) {
    if pair.runs_one_statement_with_the_same_inputs()
        && let Some(found) = (pair.judge_same)([(pair.a, name_a), (pair.b, name_b)])
    {
        let [a, b] = found.steps.map(Some);
        let (title, detail) = (found.title, Some(found.detail));
        diff.scenarios.push(Scenario { kind: ScenarioKind::Parameters, title, detail, a, b });
    }
}

/// Estimates must differ by this factor, and the larger reach this many rows, to be a scenario.
const ESTIMATE_FACTOR: f64 = 10.0;
const ESTIMATE_MIN_ROWS: f64 = 100.0;
/// Memory grants must differ by this factor, and the larger reach this many KB.
const MEMORY_FACTOR: f64 = 4.0;
const MEMORY_MIN_KB: f64 = 10.0 * 1024.0;
/// Statistics this far behind their table's data are worth naming.
const STALE_SHARE: f64 = 0.1;
const MAX_ESTIMATES: usize = 3;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ScenarioKind {
    /// The plans are for different statement text.
    Statement,
    /// One plan is estimated, the other actual (or generic).
    PlanKind,
    /// SQL Server's cardinality estimator version differs (compatibility level or hint).
    Estimator,
    /// Native parameter context differs or qualifies a comparison of measured runtime work.
    Parameters,
    /// Row estimates differ between the plans, or from what actually happened.
    Estimates,
    /// The two plans read the same table through different indexes.
    Index,
    /// One plan converts a column's type before comparing it, so it can't seek an index on it.
    Conversion,
    /// One plan runs in parallel and the other doesn't.
    Parallelism,
    /// Memory grants differ a lot, or one plan spills.
    Memory,
}

/// One condition that differs between the plans, with what it does to the plan.
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Scenario {
    pub kind: ScenarioKind,
    pub title: String,
    pub detail: Option<String>,
    /// Node in plan A this is about, when it is about one.
    pub a: Option<u32>,
    pub b: Option<u32>,
}

/// Statistics a verified snapshot supplies for the plans it owns.
#[derive(Clone, Debug)]
pub struct CatalogStatistic {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub last_updated: Option<String>,
    pub rows: Option<f64>,
    pub rows_sampled: Option<f64>,
    pub modifications: Option<f64>,
    pub auto_created: bool,
}

/// A caller-verified catalog source associated with one exact portable plan.
#[derive(Clone)]
pub struct CompareCatalog<'a> {
    plan: &'a Plan,
    report_id: &'a str,
    taken_at: &'a str,
    revision: String,
    database: &'a str,
    comparable_identity: Option<String>,
    statistics: Vec<CatalogStatistic>,
}

impl<'a> CompareCatalog<'a> {
    pub fn from_verified_catalog(
        plan: &'a Plan,
        report_id: &'a str,
        taken_at: &'a str,
        revision: String,
        database: &'a str,
        comparable_identity: Option<String>,
        statistics: Vec<CatalogStatistic>,
    ) -> Self {
        Self { plan, report_id, taken_at, revision, database, comparable_identity, statistics }
    }

    pub fn from_snapshot_statistics(
        plan: &'a Plan,
        report_id: &'a str,
        taken_at: &'a str,
        revision: String,
        database: &'a str,
        identity: Option<&culprit_model::identity::DatabaseIdentity>,
        statistics: &[culprit_model::catalog::StatisticsInfo],
    ) -> culprit_model::Result<Self> {
        let comparable_identity =
            identity.map(culprit_model::identity::DatabaseIdentity::comparable_wire).transpose()?.flatten();
        let statistics = statistics
            .iter()
            .map(|row| CatalogStatistic {
                schema: row.schema.clone(),
                table: row.table.clone(),
                name: row.name.clone(),
                last_updated: row.last_updated.clone(),
                rows: row.rows,
                rows_sampled: row.rows_sampled,
                modifications: row.modifications,
                auto_created: row.auto_created,
            })
            .collect();
        Ok(Self::from_verified_catalog(plan, report_id, taken_at, revision, database, comparable_identity, statistics))
    }

    fn same_source(&self, other: &Self) -> bool {
        self.report_id == other.report_id
            && self.taken_at == other.taken_at
            && self.revision == other.revision
            && self.database == other.database
            && self.comparable_identity.is_some()
            && self.comparable_identity == other.comparable_identity
    }

    fn statistics(&self) -> CatalogStatistics<'_> {
        CatalogStatistics {
            plan: self.plan,
            statistics: &self.statistics,
            taken_at: self.taken_at,
            database: self.database,
        }
    }
}

/// Each catalog is tied to one immutable comparison operand.
#[derive(Clone, Default)]
pub struct CompareCatalogs<'a> {
    before: Option<CompareCatalog<'a>>,
    after: Option<CompareCatalog<'a>>,
}

impl<'a> CompareCatalogs<'a> {
    pub fn new(before: Option<CompareCatalog<'a>>, after: Option<CompareCatalog<'a>>) -> Self {
        Self { before, after }
    }

    pub(crate) fn for_pair(
        &self,
        before: PlanInput<'_>,
        after: PlanInput<'_>,
    ) -> culprit_model::Result<ScenarioCatalogs<'_>> {
        if [(self.before.as_ref(), before), (self.after.as_ref(), after)]
            .into_iter()
            .any(|(catalog, view)| catalog.is_some_and(|c| !std::ptr::eq(c.plan, view.wire())))
        {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        Ok(ScenarioCatalogs {
            before: self.before.as_ref().map(CompareCatalog::statistics),
            after: self.after.as_ref().map(CompareCatalog::statistics),
            shared: self
                .before
                .as_ref()
                .zip(self.after.as_ref())
                .filter(|(a, b)| a.same_source(b))
                .map(|(a, _)| a.statistics()),
        })
    }
}

#[derive(Clone, Copy)]
struct CatalogStatistics<'a> {
    plan: &'a Plan,
    statistics: &'a [CatalogStatistic],
    taken_at: &'a str,
    database: &'a str,
}

impl<'a> CatalogStatistics<'a> {
    fn relations(self) -> HashMap<u32, &'a culprit_model::PlanRelationName> {
        self.plan.nodes().into_iter().filter_map(|node| Some((node.id, node.names.relation.as_ref()?))).collect()
    }

    fn covers(self, relation: &culprit_model::PlanRelationName) -> bool {
        relation.catalog.as_ref().is_none_or(|qualifier| qualifier.as_str() == self.database)
    }
}

/// Association is checked before redaction clones the operands.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScenarioCatalogs<'a> {
    before: Option<CatalogStatistics<'a>>,
    after: Option<CatalogStatistics<'a>>,
    shared: Option<CatalogStatistics<'a>>,
}

/// Establish a conversion on the admitted plan. Its display copy can have a masked catalog
/// qualifier, which is deliberately not a legal column reference. Only return display text.
fn conversion_expression<'a>(source: PlanInput<'_>, display: &'a Plan) -> Option<&'a str> {
    let plan = source.wire();
    let policy = source.policy();
    let current = |text: &str| {
        !crate::insights::predicates::current_conversions_in(plan, policy.dialect(), policy.grammar(), text).is_empty()
    };
    for (fact, shown) in plan.facts().conversions.iter().zip(&display.facts().conversions) {
        if current(&fact.expression) {
            return Some(&shown.expression);
        }
    }
    for (node, shown) in plan.nodes().into_iter().zip(display.nodes()) {
        if node.id != shown.id || !node.warnings.contains(&PlanWarning::ImplicitConversion) {
            continue;
        }
        for (predicate, rendered) in
            [(&node.predicate, &shown.predicate), (&node.seek_predicate, &shown.seek_predicate)]
        {
            if predicate.as_deref().is_some_and(current) {
                return rendered.as_deref();
            }
        }
    }
    None
}

pub(crate) fn scenarios(
    a: &Plan,
    b: &Plan,
    diff: &PlanDiff,
    name_a: &PlanName<'_>,
    name_b: &PlanName<'_>,
    catalogs: ScenarioCatalogs<'_>,
    sources: [PlanInput<'_>; 2],
) -> Vec<Scenario> {
    let policies = sources.map(PlanInput::policy);
    let mut out = Vec::new();
    let nodes_a: HashMap<u32, &PlanNode> = a.nodes().into_iter().map(|n| (n.id, n)).collect();
    let nodes_b: HashMap<u32, &PlanNode> = b.nodes().into_iter().map(|n| (n.id, n)).collect();
    let pairs: Vec<(&PlanNode, &PlanNode)> =
        diff.matches.iter().filter_map(|m| Some((*nodes_a.get(&m.a)?, *nodes_b.get(&m.b)?))).collect();

    if let (Some(sa), Some(sb)) = (a.statement.as_deref(), b.statement.as_deref())
        && a.engine == b.engine
        && statement_shapes_differ(sa, sb, sources)
    {
        out.push(Scenario {
            kind: ScenarioKind::Statement,
            title: t!("core.plan_compare.statement.title"),
            detail: Some(t!("core.plan_compare.statement.detail")),
            a: None,
            b: None,
        });
    }

    if a.kind != b.kind {
        let (actual, other) = if a.kind == PlanKind::Actual { (name_a, name_b) } else { (name_b, name_a) };
        let title = if a.kind == PlanKind::Actual || b.kind == PlanKind::Actual {
            t!("core.plan_compare.plan_kind.actual", plan = actual.initial, other = other)
        } else {
            t!(
                "core.plan_compare.plan_kind.kinds",
                plan = name_a.initial,
                kind = kind_word(a.kind),
                other = name_b,
                other_kind = kind_word(b.kind)
            )
        };
        out.push(Scenario {
            kind: ScenarioKind::PlanKind,
            title,
            detail: Some(t!("core.plan_compare.plan_kind.detail")),
            a: None,
            b: None,
        });
    }

    let ce = |p: &Plan| p.facts().cardinality_estimator.map(|v| v.to_string());
    if let (Some(x), Some(y)) = (ce(a), ce(b))
        && x != y
    {
        out.push(Scenario {
            kind: ScenarioKind::Estimator,
            title: t!(
                "core.plan_compare.estimator.title",
                version = x,
                plan = name_a,
                other_version = y,
                other = name_b
            ),
            detail: Some(t!("core.plan_compare.estimator.detail")),
            a: None,
            b: None,
        });
    }

    let params = |p: &Plan| p.facts().compiled_parameters.clone();
    let parameters_differ = matches!((params(a), params(b)), (Some(x), Some(y)) if x != y);
    if let (Some(x), Some(y)) = (params(a), params(b))
        && x != y
    {
        out.push(Scenario {
            kind: ScenarioKind::Parameters,
            title: t!(
                "core.plan_compare.parameters.title",
                plan = name_a,
                values = x,
                other = name_b,
                other_values = y
            ),
            detail: Some(t!("core.plan_compare.parameters.detail")),
            a: None,
            b: None,
        });
    }

    let [ga, gb] = [policies[0].grammar(), policies[1].grammar()];
    estimate_scenarios(&mut out, &pairs, (a, name_a, ga), (b, name_b, gb), parameters_differ, catalogs);

    // Per table, the indexes each plan reads it through (a seek plus a lookup uses two; a scan of the table uses one).
    let mut lines: Vec<(String, String)> = Vec::new();
    for (table_name, (in_a, in_b)) in index_use(a, b, ga, gb) {
        if in_a == in_b {
            continue;
        }
        let uses =
            |list: &[String]| if list.is_empty() { t!("core.plan_compare.index.none") } else { format::list(list) };
        lines.push((
            table_name.clone(),
            t!(
                "core.plan_compare.index.line",
                table = &table_name,
                plan = name_a,
                indexes = uses(&in_a),
                other = name_b,
                other_indexes = uses(&in_b)
            ),
        ));
    }
    if !lines.is_empty() {
        let tables: Vec<String> = lines.iter().map(|(t, _)| t.clone()).collect();
        let mut detail: Vec<String> = lines.into_iter().map(|(_, l)| l).collect();
        detail.push(t!("core.plan_compare.index.detail"));
        out.push(Scenario {
            kind: ScenarioKind::Index,
            title: t!("core.plan_compare.index.title", tables = format::list(&tables)),
            detail: Some(detail.join(" ")),
            a: None,
            b: None,
        });
    }

    let ca = conversion_expression(sources[0], a);
    let cb = conversion_expression(sources[1], b);
    if ca.is_some() != cb.is_some() {
        let (who, other, what) = if cb.is_some() { (name_b, name_a, cb) } else { (name_a, name_b, ca) };
        let mut detail = vec![t!("core.plan_compare.conversion.detail")];
        if let Some(expr) = what {
            detail.push(t!("core.plan_compare.conversion.here", expression = format::predicate(expr)));
        }
        detail.push(t!("core.plan_compare.conversion.cause"));
        out.push(Scenario {
            kind: ScenarioKind::Conversion,
            title: t!("core.plan_compare.conversion.title", plan = who.initial, other = other),
            detail: Some(detail.join(" ")),
            a: None,
            b: None,
        });
    }

    let (pa, pb) = (parallel(a), parallel(b));
    if pa.is_some() != pb.is_some() {
        let (yes, no, plan_no, dop) =
            if let Some(d) = pa { (name_a, name_b, b, d) } else { (name_b, name_a, a, pb.unwrap_or(0)) };
        let reason = plan_no.facts().parallelism_blocker.as_ref().map(|r| humanize(r));
        out.push(Scenario {
            kind: ScenarioKind::Parallelism,
            title: if dop > 1 {
                t!(
                    "core.plan_compare.parallelism.title_threads",
                    plan = yes.initial,
                    threads = format::digits(dop.to_string()),
                    other = no
                )
            } else {
                t!("core.plan_compare.parallelism.title", plan = yes.initial, other = no)
            },
            detail: Some(match reason {
                Some(r) => t!("core.plan_compare.parallelism.blocked", plan = no.initial, reason = r),
                None => t!("core.plan_compare.parallelism.detail"),
            }),
            a: None,
            b: None,
        });
    }

    out.extend(memory_scenario((a, name_a), (b, name_b)));
    let spills = |p: &Plan| p.has_warning(PlanWarning::Spill);
    if spills(a) != spills(b) {
        let (yes, no) = if spills(b) { (name_b, name_a) } else { (name_a, name_b) };
        out.push(Scenario {
            kind: ScenarioKind::Memory,
            title: t!("core.plan_compare.spill.title", plan = yes.initial, other = no),
            detail: Some(t!("core.plan_compare.spill.detail")),
            a: None,
            b: None,
        });
    }
    out
}

/// How much memory a run of the plan got, or would get.
#[derive(Clone, Copy)]
enum RunMemory {
    /// What the server reserved for the run.
    Measured(f64),
    Planned(f64),
    /// The plan names only a part, and nobody knows how large the rest is.
    PartlyPlanned,
}

impl RunMemory {
    fn of(plan: &Plan) -> Option<Self> {
        let facts = plan.facts();
        match (facts.memory_granted_kb, facts.memory_desired_kb) {
            (Some(granted), _) => Some(Self::Measured(granted)),
            _ if facts.memory_desired_is_partial => Some(Self::PartlyPlanned),
            (None, desired) => desired.map(Self::Planned),
        }
    }
}

/// Only amounts of the same kind are compared. Where they aren't, the reader learns why, because without a word the two
/// plans would seem to need the same.
fn memory_scenario((a, name_a): (&Plan, &PlanName<'_>), (b, name_b): (&Plan, &PlanName<'_>)) -> Option<Scenario> {
    use RunMemory::{Measured, PartlyPlanned, Planned};
    let reserves = |more: &PlanName<'_>, big: f64, less: &PlanName<'_>, small: f64| {
        let title = t!(
            "core.plan_compare.memory.title",
            plan = more.initial,
            memory = kb(big),
            other = less,
            other_memory = kb(small)
        );
        (title, t!("core.plan_compare.memory.detail"))
    };
    let mixed = |measured: &PlanName<'_>, got: f64, planned: &PlanName<'_>, desired: f64| {
        let title = t!(
            "core.plan_compare.memory.measured.title",
            plan = measured.initial,
            memory = kb(got),
            other = planned.initial,
            other_memory = kb(desired)
        );
        (title, t!("core.plan_compare.memory.measured.detail"))
    };
    let partly = |plan: &PlanName<'_>, other: &PlanName<'_>| {
        let title = t!("core.plan_compare.memory.partial.title", plan = plan.initial, other = other);
        (title, t!("core.plan_compare.memory.partial.detail"))
    };
    let is_worth_a_line = |one: f64, other: f64| one.max(other) >= MEMORY_MIN_KB;
    let (title, detail) = match (RunMemory::of(a)?, RunMemory::of(b)?) {
        (Measured(one), Measured(other)) | (Planned(one), Planned(other)) => {
            if !is_worth_a_line(one, other) || ratio_with_floor(one, other, 1.0) < MEMORY_FACTOR {
                return None;
            }
            if other > one { reserves(name_b, other, name_a, one) } else { reserves(name_a, one, name_b, other) }
        }
        (Measured(got), Planned(desired)) if is_worth_a_line(got, desired) => mixed(name_a, got, name_b, desired),
        (Planned(desired), Measured(got)) if is_worth_a_line(got, desired) => mixed(name_b, got, name_a, desired),
        (PartlyPlanned, Measured(known) | Planned(known)) if known > 0.0 => partly(name_a, name_b),
        (Measured(known) | Planned(known), PartlyPlanned) if known > 0.0 => partly(name_b, name_a),
        _ => return None,
    };
    Some(Scenario { kind: ScenarioKind::Memory, title, detail: Some(detail), a: None, b: None })
}

fn estimate_scenarios(
    out: &mut Vec<Scenario>,
    pairs: &[(&PlanNode, &PlanNode)],
    (a, name_a, ga): (&Plan, &PlanName<'_>, &culprit_model::GrammarProfile),
    (b, name_b, gb): (&Plan, &PlanName<'_>, &culprit_model::GrammarProfile),
    parameters_differ: bool,
    catalogs: ScenarioCatalogs<'_>,
) {
    let mut found: Vec<(f64, Scenario)> = Vec::new();
    // The reply is worded from masked plans. Catalog qualifications belong to their originals.
    let before_relations = catalogs.before.map(CatalogStatistics::relations).unwrap_or_default();
    let after_relations = catalogs.after.map(CatalogStatistics::relations).unwrap_or_default();
    // Between the plans: the same step expecting very different row counts.
    for (x, y) in pairs {
        if x.facts().estimated_rows_unavailable || y.facts().estimated_rows_unavailable {
            continue;
        }
        let (ta, tb) = (x.est_rows_total(), y.est_rows_total());
        // A step run once per outer row (a nested loop's inner side) is estimated per execution: two seeks that each
        // expect one row differ only in how often they run, which their outer sides' own estimates say. And a seek
        // per row against one scan of the table expects as many rows overall: a different plan, not another estimate.
        let repeats = x.est_executions > 1.0 || y.est_executions > 1.0;
        let (ea, eb) = if repeats { (x.est_rows, y.est_rows) } else { (ta, tb) };
        if ta.max(tb) < ESTIMATE_MIN_ROWS
            || ratio_with_floor(ta, tb, 1.0) < ESTIMATE_FACTOR
            || ratio_with_floor(ea, eb, 1.0) < ESTIMATE_FACTOR
            || (x.names.relation.is_none() && x.object.is_none())
        {
            continue;
        }
        let why = if parameters_differ {
            Some(t!("core.plan_compare.estimates.parameters"))
        } else {
            catalogs
                .shared
                .and_then(|ctx| {
                    let before = before_relations.get(&x.id)?;
                    let after = after_relations.get(&y.id)?;
                    if !ctx.covers(after) {
                        return None;
                    }
                    stale(ctx, before, ga)
                })
                .map(|s| [s, t!("core.plan_compare.estimates.compiled_around_update")].join(" "))
                .or_else(|| Some(t!("core.plan_compare.estimates.detail")))
        };
        let (expected, other_expected) = (rows(ea), rows(eb));
        found.push((
            ratio_with_floor(ea, eb, 1.0),
            Scenario {
                kind: ScenarioKind::Estimates,
                title: if repeats {
                    t!(
                        "core.plan_compare.estimates.title_per_execution",
                        table = crate::plan_diff::table_for(y, gb),
                        plan = name_a,
                        rows = expected,
                        other = name_b,
                        other_rows = other_expected
                    )
                } else {
                    t!(
                        "core.plan_compare.estimates.title",
                        table = crate::plan_diff::table_for(y, gb),
                        plan = name_a,
                        rows = expected,
                        other = name_b,
                        other_rows = other_expected
                    )
                },
                detail: why,
                a: Some(x.id),
                b: Some(y.id),
            },
        ));
    }
    // Within an executed plan: estimated vs actual, by the rule behind the Misestimate warning
    // (`PlanNode::misestimates`): the estimate for the runs that happened, and an operator a Limit, a semi join or a
    // merge join stopped early isn't blamed for the rows it never had to read.
    for (plan, name, grammar, side_a, context, relations) in [
        (a, name_a, ga, true, catalogs.before, &before_relations),
        (b, name_b, gb, false, catalogs.after, &after_relations),
    ] {
        let nodes: HashMap<u32, &PlanNode> = plan.nodes().into_iter().map(|n| (n.id, n)).collect();
        for (id, factor) in plan.root.misestimates() {
            let Some(node) = nodes.get(&id) else { continue };
            // Data access only: the operators above repeat the same misestimate.
            let Some(actual) = node.act_rows else { continue };
            if node.names.relation.is_none() && node.object.is_none() {
                continue;
            }
            let estimated = node.est_rows_for_runs();
            let title = t!(
                "core.plan_compare.estimates.misestimate",
                plan = name.initial,
                rows = rows(estimated),
                table = crate::plan_diff::table_for(node, grammar),
                actual = format::count(actual)
            );
            let detail = context
                .and_then(|ctx| stale(ctx, relations.get(&node.id)?, grammar))
                .or_else(|| Some(t!("core.plan_compare.estimates.misestimate_detail")));
            let (ia, ib) = if side_a { (Some(node.id), None) } else { (None, Some(node.id)) };
            found.push((factor.abs(), Scenario { kind: ScenarioKind::Estimates, title, detail, a: ia, b: ib }));
        }
    }
    found.sort_by(|x, y| y.0.total_cmp(&x.0));
    out.extend(found.into_iter().take(MAX_ESTIMATES).map(|(_, s)| s));
}

/// A table, the indexes plan A reads it through and the indexes plan B reads it through.
type IndexUse = (String, (Vec<String>, Vec<String>));

/// How each plan reads the tables both plans read.
fn index_use(
    a: &Plan,
    b: &Plan,
    ga: &culprit_model::GrammarProfile,
    gb: &culprit_model::GrammarProfile,
) -> Vec<IndexUse> {
    let collect = |p: &Plan, grammar: &culprit_model::GrammarProfile| {
        let mut map: Vec<(culprit_model::PlanRelationName, Vec<String>)> = Vec::new();
        for n in p.nodes() {
            let Some(name) = n.names.relation.as_ref() else { continue };
            let entry = match map.iter_mut().position(|(k, _)| crate::plan_diff::same_object(k, name)) {
                Some(i) => &mut map[i].1,
                None => {
                    map.push((name.clone(), Vec::new()));
                    &mut map.last_mut().expect("just pushed").1
                }
            };
            if let Some(index) = n.names.index.as_ref() {
                let name = culprit_model::plan::format_plan_ident_for_grammar(index.as_str(), grammar);
                if !entry.iter().any(|e| e.eq_ignore_ascii_case(&name)) {
                    entry.push(name);
                }
            }
        }
        map
    };
    let (ma, mb) = (collect(a, ga), collect(b, gb));
    ma.into_iter()
        .filter_map(|(t, mut ia)| {
            let mut ib = mb.iter().find(|(other, _)| crate::plan_diff::same_object(other, &t))?.1.clone();
            ia.sort_by_key(|x| x.to_lowercase());
            ib.sort_by_key(|x| x.to_lowercase());
            let same = ia.len() == ib.len() && ia.iter().zip(&ib).all(|(x, y)| x.eq_ignore_ascii_case(y));
            let rendered_table = culprit_model::plan::format_plan_ident_for_grammar(t.relation.as_str(), ga);
            Some((rendered_table, if same { (ia.clone(), ia) } else { (ia, ib) }))
        })
        .collect()
}

/// "Statistics on orders are stale: 23% of the table changed since they were updated, 6 days before the scan." for
/// the node's table, when Culprit knows.
fn stale(
    ctx: CatalogStatistics<'_>,
    target: &culprit_model::PlanRelationName,
    grammar: &culprit_model::GrammarProfile,
) -> Option<String> {
    let name = target.relation.as_str();
    let schema = target.schema.as_ref().map(culprit_model::SqlIdent::as_str);
    if !ctx.covers(target) {
        return None;
    }
    let worst = ctx
        .statistics
        .iter()
        .filter(|s| s.table.eq_ignore_ascii_case(name) && schema.is_some_and(|sc| s.schema.eq_ignore_ascii_case(sc)))
        .filter_map(|s| Some((s.modifications? / s.rows?.max(1.0), s)))
        .max_by(|x, y| x.0.total_cmp(&y.0))?;
    if worst.0 < STALE_SHARE {
        return None;
    }
    let age = worst.1.last_updated.as_deref().and_then(|updated| format::age_between(updated, ctx.taken_at));
    let table = culprit_model::plan::format_plan_ident_for_grammar(name, grammar);
    let share = format::percent(worst.0.min(9.99));
    Some(match age {
        Some(age) => t!("core.plan_compare.stale_age", table = table, share = share, age = age),
        None => t!("core.plan_compare.stale", table = table, share = share),
    })
}

/// The statement fingerprinted under each plan's grammar, so the same query with other values compares equal.
fn statement_shapes_differ(a: &str, b: &str, [pa, pb]: [PlanInput<'_>; 2]) -> bool {
    let a = culprit_model::sql::fingerprint::fingerprint_for_grammar(a, pa.grammar()).key;
    let b = culprit_model::sql::fingerprint::fingerprint_for_grammar(b, pb.grammar()).key;
    a != b
}

/// Threads when the plan runs in parallel: SQL Server's DegreeOfParallelism, or parallelism operators (Gather).
fn parallel(plan: &Plan) -> Option<u32> {
    let dop = plan.facts().degree_of_parallelism;
    if let Some(d) = dop {
        return (d > 1).then_some(d);
    }
    plan.nodes().iter().any(|n| n.kind == NodeKind::Parallelism).then_some(0)
}

/// "CouldNotGenerateValidParallelPlan" → "could not generate valid parallel plan".
fn humanize(reason: &str) -> String {
    let mut out = String::new();
    for (i, c) in reason.chars().enumerate() {
        if c.is_uppercase() && i > 0 {
            out.push(' ');
        }
        out.extend(c.to_lowercase());
    }
    out
}

fn rows(n: f64) -> String {
    t!("core.plan_compare.rows", n = n.round(), count = format::count(n))
}

fn kind_word(kind: PlanKind) -> String {
    match kind {
        PlanKind::Compiled => t!("core.plan_compare.kind.compiled"),
        PlanKind::Estimated => t!("core.plan_compare.kind.estimated"),
        PlanKind::Generic => t!("core.plan_compare.kind.generic"),
        PlanKind::Actual => t!("core.plan_compare.kind.actual"),
    }
}

fn kb(value: f64) -> String {
    format::bytes(value * 1024.0)
}

/// Names supplied by a person keep their spelling. Built-in names provide both grammatical positions explicitly.
#[derive(Clone, Copy)]
pub(crate) struct PlanName<'a> {
    pub inline: &'a str,
    pub initial: &'a str,
}

impl<'a> PlanName<'a> {
    pub fn supplied(name: &'a str) -> Self {
        Self { inline: name, initial: name }
    }
}

impl From<&PlanName<'_>> for culprit_model::i18n::Arg {
    fn from(value: &PlanName<'_>) -> Self {
        Self::from(value.inline)
    }
}

#[cfg(test)]
#[ts_rs::writer]
#[test]
fn export_types() {
    let Some(directory) = std::env::var_os("TS_RS_EXPORT_DIR") else { return };
    let config = ts_rs::Config::new().with_out_dir(directory);
    <ScenarioKind as ts_rs::TS>::export(&config).unwrap();
    <Scenario as ts_rs::TS>::export(&config).unwrap();
}
