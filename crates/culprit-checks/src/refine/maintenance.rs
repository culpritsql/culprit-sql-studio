//! Resolve shared maintenance causes from typed source facts, then apply state and render their explanation.

use std::collections::{BTreeMap, BTreeSet};

use culprit_model::dialect::{Dialect, GrammarProfile, MaintenanceKind};
use culprit_model::finding::{CatalogObjectRef, FindingCause, FindingRole, FixActionKind, SubjectKind};
use culprit_model::key;
use culprit_model::refinement::{RefinementDecision, RefinementOutcome};
use culprit_model::resources::CleanupHorizon;
use culprit_model::sql::maintenance_statement_for_grammar;

use crate::stale_statistics::CHANGES_SINCE_UPDATE;
use culprit_check_kit::maintenance::RetentionSlotProof;
use culprit_check_kit::sql_lint::split_statements;

use super::{MAX_REFINE_SQL_BYTES, PortableFacts, RefinableFinding, RefineContext, RefinePlan, RefineTable};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Compiles,
    Statistics,
    Slot,
}

impl Policy {
    pub fn id(self) -> &'static str {
        match self {
            Self::Compiles => "plan-cache-carries-compiles",
            Self::Statistics => "dead-rows-carry-statistics",
            Self::Slot => "slot-carries-cleanup",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Compiles => "the plan cache finding carries the compile load",
            Self::Statistics => "dead rows absorb the table's stale statistics",
            Self::Slot => "a replication slot's finding carries the cleanup it holds back",
        }
    }
}

/// The compile pressure metrics the plan cache finding carries: its compiles, not its recompiles.
pub const COMPILES: [&str; 2] =
    [key!("check.compile_pressure.metric.compiles"), key!("check.compile_pressure.metric.per_minute")];

#[derive(Clone, Debug, PartialEq)]
pub enum Evidence {
    Compiles,
    Statistics { changes: Option<f64>, refresh: Option<culprit_model::AdviceSql> },
    Slot { transactions: f64, catalog_only: bool },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub from: usize,
    pub into: usize,
    pub evidence: Evidence,
}

/// Positive retention match linking a held-cleanup finding to its replication slot proof.
#[derive(Clone, Debug, PartialEq)]
pub struct SlotHold {
    pub from: usize,
    pub name: String,
    pub transactions: f64,
    pub catalog_only: bool,
}

pub fn slot_holds<F: RefinableFinding>(proofs: &[RetentionSlotProof], findings: &[F]) -> Vec<SlotHold> {
    if proofs.is_empty() {
        return Vec::new();
    }
    findings
        .iter()
        .enumerate()
        .filter(|(_, finding)| finding.facts().refine_role == Some(FindingRole::HeldCleanup))
        .filter_map(|(from, finding)| {
            let facts = finding.facts();
            let key = facts.cleanup_retention_key.as_ref()?;
            let horizon = facts.cleanup_horizon?;
            let holder = proofs.iter().find(|proof| proof.horizon == horizon && &proof.key == key)?;
            Some(SlotHold {
                from,
                name: holder.name.clone(),
                transactions: holder.transactions as f64,
                catalog_only: horizon != CleanupHorizon::Data,
            })
        })
        .collect()
}

pub fn decide<F: RefinableFinding, Tb: RefineTable>(
    policy: Policy,
    tables: &[Tb],
    slots: &[SlotHold],
    findings: &[F],
    dialect: &dyn Dialect,
) -> Vec<Decision> {
    let mut out = Vec::new();
    match policy {
        Policy::Compiles => {
            if let (Some(from), Some(into)) = (
                findings.iter().position(|f| f.facts().refine_role == Some(FindingRole::CompilePressure)),
                findings.iter().position(|f| f.facts().cause == Some(FindingCause::PlanCache)),
            ) {
                out.push(Decision { from, into, evidence: Evidence::Compiles });
            }
        }
        Policy::Statistics => {
            let mut cleanup_by_table = BTreeMap::new();
            for (index, cleanup) in
                findings.iter().enumerate().filter(|(_, f)| f.facts().cause == Some(FindingCause::DeadRows))
            {
                if let Some(table) = table_identity(tables, cleanup) {
                    cleanup_by_table.entry(table).or_insert(index);
                }
            }
            for (from, f_entry) in
                findings.iter().enumerate().filter(|(_, f)| f.facts().cause == Some(FindingCause::TableStatistics))
            {
                let Some(table) = table_identity(tables, f_entry) else { continue };
                if let Some(&into) = cleanup_by_table.get(&table) {
                    let changes =
                        f_entry.finding().metrics.iter().find(|m| m.is(CHANGES_SINCE_UPDATE)).map(|m| m.value);
                    let refresh = dialect.refresh_statistics_advice(culprit_model::AdviceRelation::Qualified {
                        schema: table.0,
                        table: table.1,
                    });
                    out.push(Decision { from, into, evidence: Evidence::Statistics { changes, refresh } });
                }
            }
        }
        Policy::Slot => {
            for holder in slots {
                if let Some(into) = findings.iter().position(|f| {
                    f.facts().refine_role == Some(FindingRole::ReplicaLag) && f.finding().subject.name == holder.name
                }) {
                    out.push(Decision {
                        from: holder.from,
                        into,
                        evidence: Evidence::Slot {
                            transactions: holder.transactions,
                            catalog_only: holder.catalog_only,
                        },
                    });
                }
            }
        }
    }
    out
}

/// A table subject selects the one distinct typed owner whose qualified name agrees exactly.
/// Only a finding without table-owning references can resolve its subject from the snapshot catalog.
fn table_identity<'a, F: RefinableFinding, Tb: RefineTable>(
    tables: &'a [Tb],
    finding: &'a F,
) -> Option<(&'a str, &'a str)> {
    let subject = &finding.finding().subject;
    if subject.kind != SubjectKind::Table {
        return None;
    }
    let mut owners = finding
        .facts()
        .catalog_refs
        .iter()
        .filter_map(|reference| match reference {
            CatalogObjectRef::Table { schema, table }
            | CatalogObjectRef::Index { schema, table, .. }
            | CatalogObjectRef::Column { schema, table, .. }
            | CatalogObjectRef::ForeignKey { schema, table, .. }
            | CatalogObjectRef::Constraint { schema, table, .. }
            | CatalogObjectRef::Statistics { schema, table, .. } => Some((schema.as_str(), table.as_str())),
            CatalogObjectRef::Sequence { .. } => None,
        })
        .peekable();
    if owners.peek().is_some() {
        return unique_subject_table(&subject.name, owners);
    }
    let tables = tables.iter().map(RefineTable::identity);
    unique_subject_table(&subject.name, tables)
}

fn unique_subject_table<'a>(
    name: &str,
    tables: impl Iterator<Item = (&'a str, &'a str)>,
) -> Option<(&'a str, &'a str)> {
    let mut matches = tables.filter(|(schema, table)| format!("{schema}.{table}") == name);
    let first = matches.next()?;
    matches.all(|table| table == first).then_some(first)
}

pub fn apply<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &mut Vec<F>,
) -> Vec<RefinementDecision> {
    let dialect = cx.profile.dialect();
    let slots =
        if matches!(policy, Policy::Slot) { slot_holds(&cx.inputs.retention_slots, findings) } else { Vec::new() };
    let decisions = decide(policy, cx.snapshot.tables, &slots, findings, dialect);
    let sources: Vec<_> = decisions.iter().map(|d| findings[d.from].clone()).collect();
    let trace = decisions
        .iter()
        .map(|d| {
            let from = findings[d.from].finding();
            RefinementDecision {
                rule: policy.id().into(),
                finding: from.id.to_string(),
                outcome: RefinementOutcome::Absorbed { into: findings[d.into].finding().id.to_string() },
                queries: from.queries.iter().map(|r| r.id.clone()).collect(),
                tables: if from.subject.kind == SubjectKind::Table {
                    vec![from.subject.name.clone()]
                } else {
                    Vec::new()
                },
            }
        })
        .collect();
    for (d, source_entry) in decisions.iter().zip(&sources) {
        let source = source_entry.finding();
        {
            let f = findings[d.into].finding_mut();
            f.severity = f.severity.max(source.severity);
            f.impact.score = f.impact.score.max(source.impact.score);
        }
        match d.evidence {
            Evidence::Compiles => {
                super::extend_metrics_from(&mut findings[d.into], source_entry, |m, _| COMPILES.iter().any(|k| m.is(k)))
            }
            Evidence::Slot { .. } => super::extend_metrics_from(&mut findings[d.into], source_entry, |m, _| {
                m.is(key!("check.held_cleanup.metric.behind"))
            }),
            Evidence::Statistics { ref refresh, .. } => {
                let f = findings[d.into].finding_mut();
                if f.facts.portable().fix_kind == Some(FixActionKind::RefreshStatistics) {
                    continue;
                }
                let Some(sql) = f.fix.as_mut().and_then(|fix| fix.sql.as_mut()) else { continue };
                if let culprit_model::SuggestedSql::Statement { text, .. } = sql
                    && fix_sql_refreshes_statistics(text, cx.profile.grammar(), cx.host.fix_refreshes_statistics)
                {
                    continue;
                }
                if let (Some(step), Some(syntax)) = (refresh, dialect.advice_syntax()) {
                    sql.append_advice(step.clone(), syntax.newline);
                }
            }
        }
    }
    for (d, source_entry) in decisions.iter().zip(&sources) {
        let source = source_entry.finding();
        let sentence = match d.evidence {
            Evidence::Compiles => {
                super::extend_verify_from(&mut findings[d.into], source_entry, |_, _| true);
                let f = findings[d.into].finding_mut();
                f.facts.portable_mut().advice.running_totals_explained |=
                    source.facts.portable().advice.running_totals_explained;
                culprit_model::message!("refine.maintenance.compiles", title = source.title.trim_end_matches('.'))
            }
            Evidence::Statistics { changes, .. } => match changes {
                Some(c) => culprit_model::message!(
                    "refine.maintenance.statistics_changes",
                    changes = culprit_model::i18n::MessageValue::Count(c)
                ),
                None => culprit_model::message!("refine.maintenance.statistics"),
            },
            Evidence::Slot { transactions, catalog_only } => {
                let transactions = culprit_model::i18n::MessageValue::Count(transactions);
                if catalog_only {
                    culprit_model::message!("refine.maintenance.slot_catalog", transactions = transactions)
                } else {
                    culprit_model::message!("refine.maintenance.slot_vacuum", transactions = transactions)
                }
            }
        };
        super::append_summary_message(&mut findings[d.into], sentence);
    }
    let gone: BTreeSet<_> = decisions.iter().map(|d| d.from).collect();
    let mut at = 0;
    findings.retain(|_| {
        let keep = !gone.contains(&at);
        at += 1;
        keep
    });
    trace
}

fn fix_sql_refreshes_statistics(
    sql: &str,
    grammar: &GrammarProfile,
    engine_check: Option<fn(&str, &GrammarProfile) -> bool>,
) -> bool {
    if sql.len() > MAX_REFINE_SQL_BYTES {
        return true;
    }
    if engine_check.is_some_and(|pred| pred(sql, grammar)) {
        return true;
    }
    split_statements(sql, grammar)
        .iter()
        .any(|stmt| matches!(maintenance_statement_for_grammar(stmt, grammar), Ok(Some(MaintenanceKind::Statistics))))
}

#[cfg(test)]
mod tests;
