//! Decide finding lifecycle and fix eligibility from evidence before changing state or composing prose.

use std::collections::BTreeSet;

use culprit_check_kit::evidence::{last_ran_by_first_scan, ran_once, shared_silence, silent_long_enough};
use culprit_check_kit::settings::parse_epoch_seconds;
use culprit_check_kit::workload_finding::slow_log_only;
use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{Actionability, FindingRole, FixActionKind, NothingToCheck};
use culprit_model::i18n::{Message, MessageValue, recipe};
use culprit_model::refinement::{FixWithholdingBasis, HistoryBasis, RefinementDecision, RefinementOutcome};
use culprit_model::sql::{creates_index_for_grammar, creates_unfiltered_index_for_grammar};
use culprit_model::workload::QueryStat;
use culprit_model::{Fix, Severity, UtcInstant, format, message, t};

use super::{
    MAX_REFINE_SQL_BYTES, PortableFacts, RefinableFinding, RefineContext, RefineLimitation, RefinePlan, RefineSnapshot,
    RefineTable, about_queries, admitted_query_plan, try_creates_something_for,
};
use crate::table_catalog::StatementTables;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Stopped,
    Creation,
    Once,
    Gone,
    Verification,
    IndexWork,
}

impl Policy {
    pub fn id(self) -> &'static str {
        match self {
            Self::Stopped => "stopped-running",
            Self::Creation => "stopped-no-creation",
            Self::Once => "ran-once",
            Self::Gone => "tables-absent",
            Self::Verification => "historical-verification",
            Self::IndexWork => "index-work",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Stopped => "statements that stopped running",
            Self::Creation => "nothing is created for statements that stopped",
            Self::Once => "statements that ran once",
            Self::Gone => "a table that is gone has nothing to change",
            Self::Verification => "a finding whose statements stopped has nothing to check",
            Self::IndexWork => "query-driven index changes need measured work",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    SourceHistory,
    LastSeen(Option<String>),
    MissingQueries(Vec<String>),
    Quiet { seconds: f64, last: String, one: bool, by_first_scan: bool },
    Stopped { seconds: f64, last: String, one: bool, by_first_scan: bool, successor: Option<String> },
    Once { one: bool, slow_log: bool },
    Gone,
    Creation { one: bool, successor: Option<String> },
    Verification,
    IndexWork,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub at: usize,
    pub queries: Vec<String>,
    pub tables: Vec<String>,
    pub change: Change,
}

fn successor_for<F, P: RefinePlan, C, V, W, Tb: RefineTable>(
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    statements: &[&QueryStat<P, C, V, W>],
    at: usize,
    limitations: &mut Vec<(usize, RefineLimitation)>,
) -> Option<String> {
    let [query] = statements else { return None };
    match cx.successor(query) {
        Ok(found) => found.map(|q| q.id.clone()),
        Err(limitation) => {
            limitations.push((at, limitation));
            None
        }
    }
}

pub fn has_measured_index_work<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    s: &RefineSnapshot<'_, P, C, V, W, Tb>,
    f: &F,
) -> bool {
    s.statements.has_index_work(f.finding().queries.iter().map(|q| q.id.as_str()))
}

pub fn recommends_unfiltered_index_in<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    s: &RefineSnapshot<'_, P, C, V, W, Tb>,
    f: &F,
    grammar: &GrammarProfile,
) -> bool {
    let finding = f.finding();
    finding.is_actionable()
        && has_measured_index_work(s, f)
        && finding.fix.as_ref().and_then(|fix| fix.sql.as_ref()).is_some_and(|sql| match sql {
            culprit_model::SuggestedSql::Advice(advice) => {
                super::creates_index_advice(f.facts())
                    && !advice
                        .parts()
                        .iter()
                        .any(|part| matches!(part, culprit_model::AdvicePart::UserExpression { .. }))
            }
            culprit_model::SuggestedSql::Statement { text, follow_up, .. } => {
                follow_up.is_none()
                    && text.len() <= MAX_REFINE_SQL_BYTES
                    && creates_unfiltered_index_for_grammar(text, grammar)
            }
        })
}

/// Absence is a claim about the full linked population. One unresolved
/// statement or a missing qualification must leave the fix available.
fn missing_tables<F, P: RefinePlan, C, V, W, Tb: RefineTable>(
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    statements: &[&QueryStat<P, C, V, W>],
) -> Result<Option<BTreeSet<String>>, RefineLimitation> {
    if let Some(oversized) = statements.iter().find(|q| q.text.len() > MAX_REFINE_SQL_BYTES) {
        return Err(RefineLimitation::SqlTooLarge { bytes: oversized.text.len(), max_bytes: MAX_REFINE_SQL_BYTES });
    }
    let snapshot = &cx.snapshot;
    if !statements.iter().all(|q| snapshot.statements.is_history(q)) {
        return Ok(None);
    }
    let mut missing = BTreeSet::new();
    for query in statements {
        let plan = admitted_query_plan(query, cx.plans);
        let Some(tables) = StatementTables::resolve(&query.text, plan, cx.profile) else { return Ok(None) };
        for name in tables.relations() {
            let Some(label) = cx.catalog().missing_relation(&snapshot.server.database, name, cx.profile.grammar())?
            else {
                return Ok(None);
            };
            missing.insert(label);
        }
    }
    Ok((!missing.is_empty()).then_some(missing))
}

pub fn decide<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &[F],
) -> Vec<Decision> {
    decide_with_limitations(policy, cx, findings).0
}

pub fn decide_with_limitations<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &[F],
) -> (Vec<Decision>, Vec<(usize, RefineLimitation)>) {
    let s = &cx.snapshot;
    let grammar = cx.profile.grammar();
    let mut decisions = Vec::new();
    let mut limitations = Vec::new();
    let mut push = |at: usize, change, tables| {
        decisions.push(Decision {
            at,
            queries: findings[at].finding().queries.iter().map(|r| r.id.clone()).collect(),
            tables,
            change,
        })
    };
    for (at, f_entry) in findings.iter().enumerate() {
        let f = f_entry.finding();
        match policy {
            Policy::Stopped => {
                if f.inactive {
                    push(at, Change::SourceHistory, Vec::new());
                }
                if !about_queries(f_entry) {
                    continue;
                }
                let Some(w) = s.statements.workload else { continue };
                let mut queries = Vec::with_capacity(f.queries.len());
                let mut missing = Vec::new();
                for reference in &f.queries {
                    match s.statements.query(&reference.id) {
                        Some(query) => queries.push(query),
                        None => missing.push(reference.id.clone()),
                    }
                }
                let last = queries.iter().filter_map(|q| q.last_seen.as_deref()).max_by(|a, b| {
                    parse_epoch_seconds(a).partial_cmp(&parse_epoch_seconds(b)).unwrap_or(std::cmp::Ordering::Equal)
                });
                push(at, Change::LastSeen(last.map(str::to_owned)), Vec::new());
                if !missing.is_empty() || queries.is_empty() {
                    push(at, Change::MissingQueries(missing), Vec::new());
                    continue;
                }
                let Some((seconds, last)) = shared_silence(w, &queries, s.statements.complete) else { continue };
                let one = queries.len() == 1;
                let by_first_scan = last_ran_by_first_scan(w, last);
                let last = last.to_owned();
                if silent_long_enough(seconds) {
                    let successor = successor_for(cx, &queries, at, &mut limitations);
                    push(at, Change::Stopped { seconds, last, one, by_first_scan, successor }, Vec::new());
                } else {
                    push(at, Change::Quiet { seconds, last, one, by_first_scan }, Vec::new());
                }
            }
            Policy::Once if !f.inactive && about_queries(f_entry) => {
                if let Some(q) = s.complete_queries(f_entry).filter(|q| !q.is_empty() && q.iter().all(|q| ran_once(q)))
                {
                    push(
                        at,
                        Change::Once { one: q.len() == 1, slow_log: slow_log_only(s.statements.workload) },
                        Vec::new(),
                    );
                }
            }
            Policy::Gone if about_queries(f_entry) => {
                let Some(statements) = s.complete_queries(f_entry) else { continue };
                match missing_tables(cx, &statements) {
                    Ok(Some(tables)) => push(at, Change::Gone, tables.into_iter().collect()),
                    Ok(None) => {}
                    Err(limitation) => limitations.push((at, limitation)),
                }
            }
            Policy::Creation if f.inactive && s.statements.workload.is_some() => {
                match try_creates_something_for(f_entry, grammar) {
                    Ok(true) => {
                        let q = s.complete_queries(f_entry).unwrap_or_default();
                        let successor = successor_for(cx, &q, at, &mut limitations);
                        push(at, Change::Creation { one: f.queries.len() <= 1, successor }, Vec::new());
                    }
                    Ok(false) => {}
                    Err(limitation) => limitations.push((at, limitation)),
                }
            }
            Policy::Verification if f.inactive => push(at, Change::Verification, Vec::new()),
            Policy::IndexWork if !f.inactive => {
                let f_facts = f_entry.facts();
                if f_facts.refine_role == Some(FindingRole::UnindexedForeignKey)
                    || (f.queries.is_empty()
                        && !matches!(
                            f_facts.refine_role,
                            Some(
                                FindingRole::MissingIndex
                                    | FindingRole::FilteredScan
                                    | FindingRole::PlanInsights
                                    | FindingRole::TuningAdvice
                            )
                        ))
                {
                    continue;
                }
                let creates_idx = match f_facts.fix_kind {
                    Some(FixActionKind::CreateIndex) => true,
                    Some(_) => false,
                    None => match f.fix.as_ref().and_then(|fix| fix.sql.as_ref()) {
                        Some(culprit_model::SuggestedSql::Statement { text: sql, .. })
                            if sql.len() > MAX_REFINE_SQL_BYTES =>
                        {
                            limitations.push((
                                at,
                                RefineLimitation::SqlTooLarge { bytes: sql.len(), max_bytes: MAX_REFINE_SQL_BYTES },
                            ));
                            false
                        }
                        Some(culprit_model::SuggestedSql::Statement { text, .. }) => {
                            creates_index_for_grammar(text, grammar)
                        }
                        Some(culprit_model::SuggestedSql::Advice(_)) => super::creates_index_advice(f_facts),
                        None => false,
                    },
                };
                if creates_idx && !has_measured_index_work(s, f_entry) {
                    push(at, Change::IndexWork, Vec::new());
                }
            }
            _ => {}
        }
    }
    (decisions, limitations)
}

pub fn apply<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &mut [F],
) -> Vec<RefinementDecision> {
    apply_with_limitations(policy, cx, findings).0
}

pub fn apply_with_limitations<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &mut [F],
) -> (Vec<RefinementDecision>, Vec<(usize, RefineLimitation)>) {
    let (decisions, limitations) = decide_with_limitations(policy, cx, findings);
    let trace = decisions.iter().map(|d| d.record(policy, &findings[d.at])).collect();
    // All policy state is settled before rendering. Prose never chooses whether a finding is current or actionable.
    for decision in &decisions {
        decision.apply_state(&mut findings[decision.at]);
    }
    for decision in &decisions {
        decision.render(cx, &mut findings[decision.at]);
    }
    (trace, limitations)
}

/// A yes-or-no branch of a message.
fn yes(yes: bool) -> &'static str {
    if yes { "yes" } else { "no" }
}

impl Decision {
    pub fn record<F: RefinableFinding>(&self, policy: Policy, finding: &F) -> RefinementDecision {
        use Change::*;
        let finding = finding.finding();
        let outcome = match &self.change {
            SourceHistory => RefinementOutcome::Historical {
                basis: HistoryBasis::SourceMarked,
                last_seen: finding.last_seen.as_ref().map(ToString::to_string),
                quiet_seconds: None,
            },
            LastSeen(last_seen) => RefinementOutcome::LastExecution { last_seen: last_seen.clone() },
            MissingQueries(missing_queries) => {
                RefinementOutcome::InsufficientEvidence { missing_queries: missing_queries.clone() }
            }
            Quiet { seconds, last, .. } => RefinementOutcome::Quiet { last_seen: last.clone(), seconds: *seconds },
            Stopped { seconds, last, .. } => RefinementOutcome::Historical {
                basis: HistoryBasis::Stopped,
                last_seen: Some(last.clone()),
                quiet_seconds: Some(*seconds),
            },
            Once { slow_log, .. } => RefinementOutcome::Historical {
                basis: if *slow_log { HistoryBasis::SingleLoggedExecution } else { HistoryBasis::SingleExecution },
                last_seen: finding.last_seen.as_ref().map(ToString::to_string),
                quiet_seconds: None,
            },
            Gone => RefinementOutcome::Historical {
                basis: HistoryBasis::TablesAbsent,
                last_seen: finding.last_seen.as_ref().map(ToString::to_string),
                quiet_seconds: None,
            },
            Creation { .. } => RefinementOutcome::FixWithheld { basis: FixWithholdingBasis::StatementsStopped },
            IndexWork => RefinementOutcome::FixWithheld { basis: FixWithholdingBasis::InsufficientMeasuredWork },
            Verification => RefinementOutcome::HistoricalVerification,
        };
        RefinementDecision {
            rule: policy.id().into(),
            finding: finding.id.to_string(),
            outcome,
            queries: self.queries.clone(),
            tables: self.tables.clone(),
        }
    }

    pub fn apply_state<F: RefinableFinding>(&self, f: &mut F) {
        let f = f.finding_mut();
        match &self.change {
            Change::SourceHistory => f.severity = Severity::Low,
            Change::LastSeen(last) => f.last_seen = last.as_deref().and_then(|at| UtcInstant::parse(at).ok()),
            Change::Stopped { .. } => {
                f.inactive = true;
                f.severity = Severity::Low;
                f.impact.score *= 0.25;
            }
            Change::Once { .. } => {
                f.actionability = Actionability::History;
                f.severity = Severity::Low;
                f.impact.score *= 0.25;
            }
            Change::Gone => {
                f.actionability = Actionability::History;
                f.severity = Severity::Low;
                f.fix = Some(Fix { summary: String::new(), sql: None, cost: None });
                f.facts.portable_mut().messages.fix_summary = None;
            }
            Change::Creation { .. } => {
                f.fix = Some(Fix { summary: String::new(), sql: None, cost: None });
                f.facts.portable_mut().messages.fix_summary = None;
            }
            Change::IndexWork => {
                if f.actionability != Actionability::History {
                    f.actionability = Actionability::Information;
                }
                f.severity = Severity::Low;
                if let Some(fix) = &mut f.fix {
                    fix.sql = None;
                    fix.cost = None;
                }
            }
            Change::Quiet { .. } | Change::Verification | Change::MissingQueries(_) => {}
        }
        if f.fix.as_ref().is_none_or(|fix| fix.sql.is_none()) {
            f.facts.portable_mut().fix_kind = None;
        }
    }

    pub fn render<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
        &self,
        cx: &RefineContext<'_, F, P, C, V, W, Tb>,
        f_entry: &mut F,
    ) {
        let s = &cx.snapshot;
        let f = f_entry.finding_mut();
        let successor = |id: &Option<String>, creation: bool| {
            id.as_deref().and_then(|id| s.statements.query(id)).map(|q| {
                let handle = recipe(|| cx.query_handle(q));
                if creation {
                    message!("refine.lifecycle.successor_took_its_place", query = &q.id, handle = handle)
                } else {
                    message!("refine.lifecycle.successor_still_runs", query = &q.id, handle = handle)
                }
            })
        };
        let with_successor = |sentence: Message, next: &Option<String>, creation: bool| match successor(next, creation)
        {
            Some(next) => Message::append_paragraph(sentence, next),
            None => sentence,
        };
        match &self.change {
            Change::SourceHistory | Change::LastSeen(_) | Change::MissingQueries(_) => {}
            Change::Once { one, slow_log } => {
                let caveat = recipe(|| {
                    let window = s.statements.workload.map(|w| w.window_phrase()).unwrap_or_default();
                    if *slow_log {
                        t!("refine.lifecycle.logged_once", one = yes(*one), window = window)
                    } else {
                        t!("refine.lifecycle.ran_once", one = yes(*one), window = window)
                    }
                });
                super::prepend_caveat(f, caveat);
                f.facts.portable_mut().nothing_to_check = None;
                super::prepend_verify_message(f_entry, culprit_model::message!("refine.lifecycle.ran_once_verify"));
            }
            Change::Quiet { seconds, last, one, by_first_scan } => {
                let caveat = recipe(|| {
                    let (span, when) = (format::duration(seconds * 1000.0), format::short_when(last));
                    if *by_first_scan {
                        t!("refine.lifecycle.quiet_since_first_scan", one = yes(*one), span = span, when = when)
                    } else {
                        t!("refine.lifecycle.quiet", one = yes(*one), span = span, when = when)
                    }
                });
                super::prepend_caveat(f, caveat);
            }
            Change::Stopped { seconds, last, one, by_first_scan, successor: next } => {
                let caveat = recipe(|| {
                    let span = format::duration(seconds * 1000.0);
                    if *by_first_scan {
                        t!(
                            "refine.lifecycle.stopped_since_first_scan",
                            one = yes(*one),
                            span = span,
                            when = format::short_when(last)
                        )
                    } else {
                        t!(
                            "refine.lifecycle.stopped",
                            one = yes(*one),
                            last = format::moment(&last.get(..16).unwrap_or(last).replace('T', " ")),
                            span = span
                        )
                    }
                });
                super::prepend_caveat(f, with_successor(caveat, next, false));
            }
            Change::Gone => {
                f.facts.portable_mut().advice.running_totals_explained = false;
                f.facts.portable_mut().nothing_to_check = Some(NothingToCheck::Gone);
                let tables = MessageValue::list(&self.tables);
                super::replace_fix_summary(
                    f_entry,
                    message!("refine.lifecycle.gone_fix", n = self.tables.len(), tables = tables),
                );
                super::replace_verify(f_entry, message!("refine.lifecycle.gone_verify"));
            }
            Change::Creation { one, successor: next } => {
                if f.fix.is_some() {
                    let one = MessageValue::keyword(yes(*one));
                    let nothing = message!("refine.lifecycle.nothing_to_create", one = one);
                    super::replace_fix_summary(f_entry, with_successor(nothing, next, true));
                }
            }
            Change::IndexWork => {
                f.facts.portable_mut().advice.running_totals_explained = false;
                f.facts.portable_mut().nothing_to_check = None;
                super::wrap_fix_summary_parts(
                    f_entry,
                    |candidate| t!("refine.lifecycle.index_candidate", candidate = candidate),
                    |candidate| culprit_model::message!("refine.lifecycle.index_candidate", candidate = candidate),
                );
                super::replace_verify(f_entry, message!("refine.lifecycle.index_candidate_verify"));
            }
            Change::Verification => {
                if matches!(
                    f.facts.portable().nothing_to_check,
                    Some(NothingToCheck::Gone | NothingToCheck::UntilItReturns)
                ) {
                    return;
                }
                f.facts.portable_mut().nothing_to_check = Some(NothingToCheck::UntilItReturns);
                f.facts.portable_mut().advice.running_totals_explained = false;
                let line = if f.queries.is_empty() && f.facts.portable().refine_role == Some(FindingRole::MissingIndex)
                {
                    message!("refine.lifecycle.verify_if_asked_again")
                } else if f.queries.len() <= 1 {
                    message!("refine.lifecycle.verify_if_it_runs_again")
                } else {
                    message!("refine.lifecycle.verify_if_they_run_again")
                };
                super::replace_verify(f_entry, line);
            }
        }
    }
}

#[cfg(test)]
mod tests;
