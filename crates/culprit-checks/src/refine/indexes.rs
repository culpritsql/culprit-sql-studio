//! Index evidence transfers are selected from column facts and plans, before any finding is modified.

use std::collections::BTreeSet;

use culprit_model::finding::{FindingCause, FindingRole};
use culprit_model::refinement::{RefinementDecision, RefinementOutcome};
use culprit_model::{format, t};

use culprit_check_kit::index_findings::relation_target_in;
use culprit_check_kit::sql_lint::unquote_ident_for_grammar;

use super::{
    RefinableFinding, RefineContext, RefinePlan, RefineTable, admitted_query_plan, lifecycle, missing_index_serves_scan,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    MissingScan,
    PlanRequest,
    AutomaticForeignKey,
    Histogram,
}

impl Policy {
    pub fn id(self) -> &'static str {
        match self {
            Self::MissingScan => "missing-index-carries-scan",
            Self::PlanRequest => "index-carries-plan-request",
            Self::AutomaticForeignKey => "foreign-key-carries-automatic-index",
            Self::Histogram => "index-covers-histogram",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::MissingScan => "a missing-index request absorbs the scan behind it",
            Self::PlanRequest => "a plan's index request is the finding for its table and key",
            Self::AutomaticForeignKey => "an index the engine builds for itself is the foreign key's",
            Self::Histogram => "an index to add replaces a histogram",
        }
    }
}

pub enum Action<F> {
    Move { into: usize, missing_plan_node: bool },
    Automatic { into: usize, queries: Vec<String>, remaining: Option<Box<F>> },
    Histogram { by: Vec<usize>, columns: Vec<String>, full: bool },
}

pub struct Decision<F> {
    pub at: usize,
    pub action: Action<F>,
}

fn normal(name: &str, grammar: &culprit_model::dialect::GrammarProfile) -> String {
    unquote_ident_for_grammar(name, grammar).to_ascii_lowercase()
}

pub fn same_table<Tb: RefineTable>(tables: &[Tb], a: &str, b: &str) -> bool {
    let resolve = |name: &str| {
        let mut found =
            tables.iter().filter(|t| culprit_plans::insights::catalog_table_matches(name, t.schema(), t.name()));
        let first = found.next();
        (first, found.next().is_none())
    };
    match (resolve(a), resolve(b)) {
        ((Some(a), true), (Some(b), true)) => {
            a.schema().eq_ignore_ascii_case(b.schema()) && a.name().eq_ignore_ascii_case(b.name())
        }
        ((None, true), (None, true)) => a.eq_ignore_ascii_case(b) && a.contains('.') && b.contains('.'),
        _ => false,
    }
}

pub fn decide<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &[F],
) -> Vec<Decision<F>> {
    let s = &cx.snapshot;
    let tables = s.tables;
    let grammar = cx.profile.grammar();
    let mut out = Vec::new();
    for (at, f_entry) in findings.iter().enumerate() {
        let f = f_entry.finding();
        let f_facts = f_entry.facts();
        let action = match policy {
            Policy::MissingScan if f_facts.refine_role == Some(FindingRole::FilteredScan) => findings
                .iter()
                .position(|g| {
                    g.facts().refine_role == Some(FindingRole::MissingIndex)
                        && g.finding().subject.name.eq_ignore_ascii_case(&f.subject.name)
                        && missing_index_serves_scan(&g.facts().index_keys, &f_facts.index_keys)
                })
                .map(|into| Action::Move { into, missing_plan_node: true }),
            Policy::PlanRequest if f_facts.cause == Some(FindingCause::IndexRequest) => {
                let leads: Option<Vec<_>> = f
                    .queries
                    .iter()
                    .map(|r| {
                        let plan = admitted_query_plan(s.statements.query(&r.id)?, cx.plans)?;
                        let hint = plan.index_hints.iter().find(|h| {
                            h.target.as_ref().and_then(|name| relation_target_in(&s.server.database, name)).is_some_and(
                                |(schema, relation)| {
                                    f.subject.name.eq_ignore_ascii_case(&format!("{schema}.{relation}"))
                                },
                            )
                        })?;
                        hint.equality.iter().chain(&hint.inequality).next().map(|k| normal(k.as_str(), grammar))
                    })
                    .collect();
                leads
                    .filter(|leads| !leads.is_empty())
                    .and_then(|leads| {
                        findings.iter().position(|g| {
                            matches!(g.facts().refine_role, Some(FindingRole::MissingIndex | FindingRole::FilteredScan))
                                && same_table(tables, &g.finding().subject.name, &f.subject.name)
                                && leads.iter().all(|lead| {
                                    g.facts().index_keys.first().is_some_and(|key| normal(key, grammar) == *lead)
                                })
                        })
                    })
                    .map(|into| Action::Move { into, missing_plan_node: false })
            }
            Policy::AutomaticForeignKey if f_facts.cause == Some(FindingCause::AutomaticIndex) => {
                let Some(positions) =
                    f.queries.iter().map(|r| s.statements.position(&r.id)).collect::<Option<Vec<_>>>()
                else {
                    continue;
                };
                let built: Vec<_> = f
                    .queries
                    .iter()
                    .zip(&positions)
                    .filter_map(|(r, &position)| {
                        let plan = admitted_query_plan(&s.statements.queries()[position], cx.plans)?;
                        let node = plan.nodes().into_iter().find(|node| Some(node.id) == r.plan_node)?;
                        let (target, keys) = node.automatic_index_target()?;
                        let table = cx.catalog().plan_relation(&s.server.database, target, grammar)?;
                        Some((r.id.clone(), table, keys))
                    })
                    .collect();
                let serves = |g: &F, position: &usize, keys: &[String]| {
                    let g_facts = g.facts();
                    let row = &tables[*position];
                    let mut owners = g_facts.catalog_refs.iter().filter_map(|owner| match owner {
                        culprit_model::finding::CatalogObjectRef::Table { schema, table } => {
                            Some((schema.as_str(), table.as_str()))
                        }
                        _ => None,
                    });
                    !g_facts.index_keys.is_empty()
                        && owners.next() == Some((row.schema(), row.name()))
                        && owners.next().is_none()
                        && keys.len() >= g_facts.index_keys.len()
                        && keys.iter().zip(&g_facts.index_keys).all(|(a, b)| a.eq_ignore_ascii_case(b))
                };
                let Some(into) = findings.iter().position(|g| {
                    g.facts().refine_role == Some(FindingRole::UnindexedForeignKey)
                        && built.iter().any(|(_, table, keys)| serves(g, table, keys))
                }) else {
                    continue;
                };
                let queries: Vec<_> = built
                    .iter()
                    .filter(|(_, table, keys)| serves(&findings[into], table, keys))
                    .map(|(q, _, _)| q.clone())
                    .collect();
                let remaining_positions: Vec<_> = f
                    .queries
                    .iter()
                    .zip(positions)
                    .filter(|(r, _)| !queries.contains(&r.id))
                    .map(|(_, position)| position)
                    .collect();
                let remaining = if remaining_positions.is_empty() {
                    None
                } else {
                    let Some(rebuild) = cx.host.rebuild_plan_insights else {
                        continue;
                    };
                    let Some(refreshed) = rebuild(&remaining_positions, &f.id) else {
                        continue;
                    };
                    Some(Box::new(refreshed))
                };
                Some(Action::Automatic { into, queries, remaining })
            }
            Policy::Histogram if f_facts.refine_role == Some(FindingRole::MissingHistogram) => {
                let wanted = &f_facts.histogram_columns;
                if wanted.is_empty() {
                    continue;
                }
                let indexes: Vec<_> = findings
                    .iter()
                    .enumerate()
                    .filter(|(_, g_entry)| {
                        let g = g_entry.finding();
                        matches!(
                            g_entry.facts().refine_role,
                            Some(FindingRole::MissingIndex | FindingRole::FilteredScan)
                        ) && g.subject.name.eq_ignore_ascii_case(&f.subject.name)
                            && lifecycle::recommends_unfiltered_index_in(s, *g_entry, grammar)
                    })
                    .collect();
                let columns: Vec<_> = wanted
                    .iter()
                    .filter(|c| {
                        indexes
                            .iter()
                            .any(|(_, g)| g.facts().index_keys.first().is_some_and(|k| k.eq_ignore_ascii_case(c)))
                    })
                    .cloned()
                    .collect();
                if columns.is_empty() {
                    continue;
                }
                let by = indexes
                    .iter()
                    .filter(|(_, g)| {
                        g.facts().index_keys.first().is_some_and(|k| columns.iter().any(|c| k.eq_ignore_ascii_case(c)))
                    })
                    .map(|(i, _)| *i)
                    .collect();
                Some(Action::Histogram { by, full: columns.len() == wanted.len(), columns })
            }
            _ => None,
        };
        if let Some(action) = action {
            out.push(Decision { at, action });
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
            let outcome = match &d.action {
                Action::Move { into, .. } | Action::Automatic { into, remaining: None, .. } => {
                    RefinementOutcome::Absorbed { into: findings[*into].finding().id.to_string() }
                }
                Action::Automatic { into, queries, .. } => RefinementOutcome::EvidenceTransferred {
                    into: findings[*into].finding().id.to_string(),
                    queries: queries.clone(),
                },
                Action::Histogram { by, columns, full } => {
                    if *full {
                        RefinementOutcome::Covered {
                            by: by.iter().map(|&i| findings[i].finding().id.to_string()).collect(),
                        }
                    } else {
                        RefinementOutcome::ColumnsCovered {
                            by: by.iter().map(|&i| findings[i].finding().id.to_string()).collect(),
                            columns: columns.clone(),
                        }
                    }
                }
            };
            let entry = findings[d.at].finding();
            RefinementDecision {
                rule: policy.id().into(),
                finding: Some(entry.id.to_string()),
                outcome,
                queries: entry.queries.iter().map(|r| r.id.clone()).collect(),
                tables: vec![entry.subject.name.clone()],
            }
        })
        .collect();
    let mut gone = BTreeSet::new();
    for d in &decisions {
        match &d.action {
            Action::Move { into, missing_plan_node } => {
                let refs = findings[d.at].finding().queries.clone();
                let target = findings[*into].finding_mut();
                for r in refs {
                    match target.queries.iter_mut().find(|q| q.id == r.id) {
                        Some(existing) if *missing_plan_node && existing.plan_node.is_none() => {
                            existing.plan_node = r.plan_node
                        }
                        Some(_) => {}
                        None => target.queries.push(r),
                    }
                }
                gone.insert(d.at);
            }
            Action::Automatic { into, queries, remaining } => {
                let refs: Vec<_> =
                    findings[d.at].finding().queries.iter().filter(|r| queries.contains(&r.id)).cloned().collect();
                let target = findings[*into].finding_mut();
                for r in refs {
                    match target.queries.iter_mut().find(|q| q.id == r.id) {
                        Some(existing) => existing.plan_node = existing.plan_node.or(r.plan_node),
                        None => target.queries.push(r),
                    }
                }
                if let Some(remaining) = remaining {
                    findings[d.at] = *remaining.clone();
                } else {
                    gone.insert(d.at);
                }
            }
            Action::Histogram { full: true, .. } => {
                gone.insert(d.at);
            }
            Action::Histogram { .. } => {}
        }
    }
    // Preserve the established order when several observations decorate the same foreign key.
    for d in decisions.iter().rev() {
        if let Action::Automatic { into, queries, .. } = &d.action {
            let sentence = culprit_model::message!(
                "refine.indexes.built_on_every_run",
                engine = cx.profile.label(),
                n = queries.len(),
                count = culprit_model::i18n::MessageValue::Digits(queries.len().to_string())
            );
            super::append_summary_message(&mut findings[*into], sentence);
        }
    }
    for d in &decisions {
        if let Action::Histogram { columns, full: false, .. } = &d.action {
            findings[d.at]
                .finding_mut()
                .caveats
                .push(t!("refine.indexes.histogram_caveat", columns = format::list(columns)));
        }
    }
    let mut at = 0;
    findings.retain(|_| {
        let keep = !gone.contains(&at);
        at += 1;
        keep
    });
    trace
}
