//! A finding is covered only by an identified cause. Select relationships without mutating findings or reading prose.

use std::collections::{BTreeMap, BTreeSet};

use culprit_model::finding::{ElapsedTimeExplanation, FindingCause, FindingRole, QueryRef, SubjectKind};
use culprit_model::plan::{NodeKind, PlanKind, PlanWarning};
use culprit_model::refinement::{RefinementDecision, RefinementOutcome};
use culprit_model::{CheckPlans, Severity, workload::family::StatementId};

use super::{
    RefinableFinding, RefineContext, RefinePlan, RefineSnapshot, RefineTable, admitted_query_plan,
    does_not_explain_elapsed_time, lifecycle,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Rewrite,
    SpillSort,
    ForeignKey,
    Regression,
    Heavy,
    /// One finding about each recorded statement. It names what the others name too.
    Statement,
}

impl Policy {
    pub fn id(self) -> &'static str {
        match self {
            Self::Rewrite => "rewrite-covers-scan",
            Self::SpillSort => "spill-covers-sort",
            Self::ForeignKey => "index-covers-foreign-key",
            Self::Regression => "regression-covers-plan-change",
            Self::Heavy => "cause-covers-heavy-query",
            Self::Statement => "one-finding-for-each-statement",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Rewrite => "a rewrite, not an index, fixes a scan behind a function or wildcard",
            Self::SpillSort => "a spill explains the big sort",
            Self::ForeignKey => "an index to add covers the foreign key",
            Self::Regression => "a regression carries its plan change",
            Self::Heavy => "a heavy query another finding explains",
            Self::Statement => "another finding about the same statement says it too",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub at: usize,
    pub by: Vec<usize>,
}

fn shares_query<F: RefinableFinding>(a: &F, b: &F) -> bool {
    a.finding().queries.iter().any(|a| b.finding().queries.iter().any(|b| a.id == b.id))
}

fn spill_covering_sort<F: RefinableFinding>(proved: &BTreeSet<(&str, u32)>, sort: &F, findings: &[F]) -> Vec<usize> {
    let sort = sort.finding();
    if sort.queries.is_empty() {
        return Vec::new();
    }
    let mut covering = BTreeSet::new();
    for reference in &sort.queries {
        if !reference.plan_node.is_some_and(|node| proved.contains(&(reference.id.as_str(), node))) {
            return Vec::new();
        }
        let matching = findings
            .iter()
            .enumerate()
            .filter(|(_, finding)| {
                finding.facts().cause == Some(FindingCause::Spill)
                    && finding
                        .finding()
                        .queries
                        .iter()
                        .any(|spill| spill.id == reference.id && spill.plan_node == reference.plan_node)
            })
            .map(|(at, _)| at)
            .collect::<Vec<_>>();
        if matching.is_empty() {
            return Vec::new();
        }
        covering.extend(matching);
    }
    covering.into_iter().collect()
}

/// Native node IDs are local to the selected plan; a query-wide spill or an estimated operator is not this proof.
fn spilling_sort_proofs<'a, F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    snapshot: &RefineSnapshot<'_, P, C, V, W, Tb>,
    findings: &'a [F],
    plans: Option<CheckPlans<'_>>,
) -> BTreeSet<(&'a str, u32)> {
    findings
        .iter()
        .filter(|finding| finding.facts().cause == Some(FindingCause::Sort))
        .flat_map(|finding| &finding.finding().queries)
        .filter_map(|reference| {
            let node = reference.plan_node?;
            selected_spilling_sort(snapshot, reference, plans).then_some((reference.id.as_str(), node))
        })
        .collect()
}

fn selected_spilling_sort<P: RefinePlan, C, V, W, Tb: RefineTable>(
    s: &RefineSnapshot<'_, P, C, V, W, Tb>,
    reference: &QueryRef,
    plans: Option<CheckPlans<'_>>,
) -> bool {
    let Some(node_id) = reference.plan_node else { return false };
    let Some(plan) = s.statements.query(&reference.id).and_then(|query| admitted_query_plan(query, plans)) else {
        return false;
    };
    if plan.kind != PlanKind::Actual {
        return false;
    }
    let nodes = plan.nodes();
    let mut matching = nodes.iter().filter(|node| node.id == node_id);
    let Some(node) = matching.next() else { return false };
    matching.next().is_none() && node.kind == NodeKind::Sort && node.warnings.contains(&PlanWarning::Spill)
}

pub fn decide<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &[F],
) -> Vec<Decision> {
    let s = &cx.snapshot;
    let grammar = cx.profile.grammar();
    let heavy = if matches!(policy, Policy::Heavy) {
        heavy_causes(s, cx.inputs.matched_tuning_population, findings)
    } else {
        BTreeMap::new()
    };
    let spilled =
        if matches!(policy, Policy::SpillSort) { spilling_sort_proofs(s, findings, cx.plans) } else { BTreeSet::new() };
    let mut out = Vec::new();
    for (at, f_entry) in findings.iter().enumerate() {
        let f = f_entry.finding();
        let f_facts = f_entry.facts();
        let by: Vec<_> = match policy {
            Policy::Rewrite if f_facts.refine_role == Some(FindingRole::FilteredScan) => {
                let Some(table) = super::table_subject(f_entry) else { continue };
                findings
                    .iter()
                    .enumerate()
                    .filter(|(_, g)| {
                        g.facts().cause == Some(FindingCause::PredicateRewrite)
                            && super::table_subject(*g) == Some(table)
                            && shares_query(f_entry, g)
                    })
                    .map(|(at, _)| at)
                    .collect()
            }
            Policy::SpillSort if f_facts.cause == Some(FindingCause::Sort) => {
                spill_covering_sort(&spilled, f_entry, findings)
            }
            Policy::ForeignKey if f_facts.refine_role == Some(FindingRole::UnindexedForeignKey) => {
                let Some(table) = super::table_subject(f_entry) else { continue };
                let cols = &f_facts.index_keys;
                if cols.is_empty() {
                    continue;
                }
                findings
                    .iter()
                    .enumerate()
                    .filter(|(_, g_entry)| {
                        let g_facts = g_entry.facts();
                        if !matches!(g_facts.refine_role, Some(FindingRole::MissingIndex | FindingRole::FilteredScan))
                            || super::table_subject(*g_entry) != Some(table)
                        {
                            return false;
                        }
                        let eligible = lifecycle::recommends_unfiltered_index_in(s, *g_entry, grammar);
                        let keys = &g_facts.index_keys;
                        eligible && cols.iter().all(|c| keys.iter().take(cols.len()).any(|k| k.eq_ignore_ascii_case(c)))
                    })
                    .map(|(at, _)| at)
                    .collect()
            }
            Policy::Regression if f_facts.refine_role == Some(FindingRole::PlanRegression) => findings
                .iter()
                .enumerate()
                .filter(|(_, g)| g.facts().refine_role == Some(FindingRole::Regression) && shares_query(f_entry, g))
                .map(|(at, _)| at)
                .collect(),
            Policy::Heavy if f_facts.refine_role == Some(FindingRole::HeavyQuery) => {
                let Some(own) = f.impact.db_time_share else {
                    continue;
                };
                f.queries
                    .iter()
                    .flat_map(|r| heavy.get(&r.id).into_iter().flatten())
                    .filter(|(_, weight, part)| *weight >= f.severity && *part >= own * 0.5)
                    .map(|(at, _, _)| *at)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            }
            Policy::Statement => main_finding(f_entry, findings).filter(|&by| by != at).into_iter().collect(),
            _ => Vec::new(),
        };
        if !by.is_empty() {
            out.push(Decision { at, by });
        }
    }
    out
}

pub fn apply<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &mut Vec<F>,
) -> Vec<RefinementDecision> {
    let decisions = decide(policy, cx, findings);
    let trace = decisions
        .iter()
        .map(|d| {
            let entry = findings[d.at].finding();
            RefinementDecision {
                rule: policy.id().into(),
                finding: entry.id.to_string(),
                outcome: RefinementOutcome::Covered {
                    by: d.by.iter().map(|&at| findings[at].finding().id.to_string()).collect(),
                },
                queries: entry.queries.iter().map(|r| r.id.clone()).collect(),
                tables: if entry.subject.kind == SubjectKind::Table {
                    vec![entry.subject.name.clone()]
                } else {
                    Vec::new()
                },
            }
        })
        .collect();
    let gone: BTreeSet<_> = decisions.iter().map(|d| d.at).collect();
    let mut at = 0;
    findings.retain(|_| {
        let keep = !gone.contains(&at);
        at += 1;
        keep
    });
    trace
}

/// Among the findings that only say how much of the recorded work the statement did, the most severe one.
fn main_finding<F: RefinableFinding>(finding: &F, findings: &[F]) -> Option<usize> {
    let statement = recorded_work(finding)?;
    let role = |finding: &F| match finding.facts().refine_role {
        Some(FindingRole::HeavyQuery) => 2,
        Some(FindingRole::LockTime) => 1,
        _ => 0,
    };
    let same = findings.iter().enumerate().filter(|(_, other)| recorded_work(*other) == Some(statement));
    same.max_by_key(|&(at, other)| (other.finding().severity, role(other), std::cmp::Reverse(at))).map(|(at, _)| at)
}

fn recorded_work<F: RefinableFinding>(finding: &F) -> Option<&StatementId> {
    finding.facts().recorded_statement.as_ref().map(|recorded| &recorded.statement.id)
}

fn heavy_causes<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    s: &RefineSnapshot<'_, P, C, V, W, Tb>,
    matched_tuning_population: bool,
    findings: &[F],
) -> BTreeMap<String, Vec<(usize, Severity, f64)>> {
    let own_share = |id: &str| s.statements.workload.and_then(|w| s.statements.query(id).map(|q| w.statement_share(q)));
    let mut causes: BTreeMap<String, Vec<(usize, Severity, f64)>> = BTreeMap::new();
    for (at, f_entry) in findings.iter().enumerate() {
        let f = f_entry.finding();
        let Some(explanation) = f_entry.facts().explains_elapsed_time else { continue };
        if does_not_explain_elapsed_time(matched_tuning_population, f_entry) {
            continue;
        }
        let Some(share) = f.impact.db_time_share else {
            continue;
        };
        let weight = match explanation {
            ElapsedTimeExplanation::Direct => Severity::High,
            ElapsedTimeExplanation::AtOwnSeverity => f.severity,
        };
        let parts: Vec<_> = match f.queries.as_slice() {
            [one] => vec![(one.id.clone(), share)],
            refs => {
                let weights: Option<Vec<_>> = refs.iter().map(|r| Some((r.id.clone(), own_share(&r.id)?))).collect();
                let Some(weights) = weights else {
                    continue;
                };
                let total: f64 = weights.iter().map(|(_, w)| w).sum();
                if total <= 0.0 {
                    continue;
                }
                weights.into_iter().map(|(id, w)| (id, share * w / total)).collect()
            }
        };
        for (id, part) in parts {
            causes.entry(id).or_default().push((at, weight, part));
        }
    }
    causes
}

#[cfg(test)]
mod tests;
