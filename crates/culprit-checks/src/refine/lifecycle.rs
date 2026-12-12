//! Decide finding lifecycle and fix eligibility from evidence before changing state or composing prose.

use std::collections::BTreeSet;

use culprit_check_kit::settings::parse_epoch_seconds;
use culprit_check_kit::workload_finding::{index_work_is_material, slow_log_only};
use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{Actionability, FindingRole, FixActionKind, NothingToCheck};
use culprit_model::refinement::{FixWithholdingBasis, HistoryBasis, RefinementDecision, RefinementOutcome};
use culprit_model::sql::{creates_index_for_grammar, creates_unfiltered_index_for_grammar};
use culprit_model::workload::QueryStat;
use culprit_model::{Fix, Severity, format, t};

use super::{
    MAX_REFINE_SQL_BYTES, PortableFacts, RefinableFinding, RefineContext, RefineLimitation, RefinePlan, RefineSnapshot,
    RefineTable, TableCatalogIndex, WriteSuccessorIndex, about_queries, admitted_query_plan, last_ran_by_first_scan,
    query_quiet, query_stopped, ran_once, try_creates_something_for, try_table_gone_indexed, write_targets_portable,
};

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

fn known_queries<'a, F: RefinableFinding, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    s: &RefineSnapshot<'a, P, C, V, W, T, Tb>,
    f: &F,
) -> Option<Vec<&'a QueryStat<P, C, V, W, T>>> {
    let w = s.workload?;
    f.finding().queries.iter().map(|r| w.query(&r.id)).collect()
}

pub fn has_measured_index_work<F: RefinableFinding, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    s: &RefineSnapshot<'_, P, C, V, W, T, Tb>,
    f: &F,
) -> bool {
    let Some(w) = s.workload else { return false };
    known_queries(s, f).is_some_and(|q| index_work_is_material(Some(w), !s.workload_absence_problem, &q))
}

pub fn recommends_unfiltered_index_in<F: RefinableFinding, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    s: &RefineSnapshot<'_, P, C, V, W, T, Tb>,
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

pub fn decide<F: RefinableFinding, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
    findings: &[F],
) -> Vec<Decision> {
    decide_with_limitations(policy, cx, findings).0
}

pub fn decide_with_limitations<F: RefinableFinding, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
    findings: &[F],
) -> (Vec<Decision>, Vec<(usize, RefineLimitation)>) {
    let s = &cx.snapshot;
    let grammar = cx.profile.grammar();
    let table_index = matches!(policy, Policy::Gone | Policy::Stopped | Policy::Creation)
        .then(|| TableCatalogIndex::build(s.tables, grammar));
    let successor_index = matches!(policy, Policy::Stopped | Policy::Creation)
        .then(|| WriteSuccessorIndex::build(s, cx.profile, cx.plans, cx.host.is_monitoring_text));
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
                let Some(w) = s.workload else { continue };
                let observed: Vec<_> = f.queries.iter().filter_map(|r| w.query(&r.id)).collect();
                let last = observed.iter().filter_map(|q| q.last_seen.clone()).max_by(|a, b| {
                    parse_epoch_seconds(a).partial_cmp(&parse_epoch_seconds(b)).unwrap_or(std::cmp::Ordering::Equal)
                });
                push(at, Change::LastSeen(last), Vec::new());
                // Missing linked queries cannot establish that ALL statements stopped or ran once.
                let Some(queries) = known_queries(s, f_entry).filter(|q| !q.is_empty()) else {
                    let missing = f.queries.iter().filter(|r| w.query(&r.id).is_none()).map(|r| r.id.clone()).collect();
                    push(at, Change::MissingQueries(missing), Vec::new());
                    continue;
                };
                let one = queries.len() == 1;
                let silences: Vec<_> =
                    queries.iter().filter_map(|q| query_stopped(s.workload, s.workload_absence_problem, q)).collect();
                if silences.len() == queries.len()
                    && let Some((seconds, last)) = silences.into_iter().min_by(|a, b| a.0.total_cmp(&b.0))
                {
                    let by_first_scan = last_ran_by_first_scan(w, &last);
                    let successor = if one {
                        match successor_index.as_ref().expect("built for Stopped").find_for(
                            s,
                            table_index.as_ref().expect("built for Stopped"),
                            queries[0],
                            grammar,
                            cx.plans,
                        ) {
                            Ok(found) => found.map(|q| q.id.clone()),
                            Err(limitation) => {
                                limitations.push((at, limitation));
                                None
                            }
                        }
                    } else {
                        None
                    };
                    push(at, Change::Stopped { seconds, last, one, by_first_scan, successor }, Vec::new());
                } else {
                    let quiet: Vec<_> =
                        queries.iter().filter_map(|q| query_quiet(s.workload, s.workload_absence_problem, q)).collect();
                    if quiet.len() == queries.len()
                        && let Some((seconds, last)) = quiet.into_iter().min_by(|a, b| a.0.total_cmp(&b.0))
                    {
                        let by_first_scan = last_ran_by_first_scan(w, &last);
                        push(at, Change::Quiet { seconds, last, one, by_first_scan }, Vec::new());
                    }
                }
            }
            Policy::Once if !f.inactive && about_queries(f_entry) => {
                if let Some(q) = known_queries(s, f_entry).filter(|q| !q.is_empty() && q.iter().all(|q| ran_once(q))) {
                    push(at, Change::Once { one: q.len() == 1, slow_log: slow_log_only(s.workload) }, Vec::new());
                }
            }
            Policy::Gone if about_queries(f_entry) => {
                let Some(statements) = known_queries(s, f_entry) else { continue };
                if let Some(oversized) = statements.iter().find(|q| q.text.len() > MAX_REFINE_SQL_BYTES) {
                    limitations.push((
                        at,
                        RefineLimitation::SqlTooLarge { bytes: oversized.text.len(), max_bytes: MAX_REFINE_SQL_BYTES },
                    ));
                    continue;
                }
                let tables: BTreeSet<String> = statements
                    .iter()
                    .flat_map(|q| {
                        let plan = admitted_query_plan(q, cx.plans);
                        let targets = write_targets_portable(q, plan, || grammar);
                        if !targets.is_empty() {
                            return targets;
                        }
                        plan.into_iter().flat_map(|p| p.nodes()).filter_map(|n| n.object.clone()).collect()
                    })
                    .collect();
                let mut all_gone = !tables.is_empty();
                let ti = table_index.as_ref().expect("built for Gone");
                for t in &tables {
                    match try_table_gone_indexed(s, ti, t, grammar, &statements) {
                        Ok(true) => {}
                        Ok(false) => {
                            all_gone = false;
                            break;
                        }
                        Err(limitation) => {
                            limitations.push((at, limitation));
                            all_gone = false;
                            break;
                        }
                    }
                }
                if all_gone {
                    push(at, Change::Gone, tables.into_iter().collect());
                }
            }
            Policy::Creation if f.inactive && s.workload.is_some() => match try_creates_something_for(f_entry, grammar)
            {
                Ok(true) => {
                    let q = known_queries(s, f_entry).unwrap_or_default();
                    let successor = if q.len() == 1 {
                        match successor_index.as_ref().expect("built for Creation").find_for(
                            s,
                            table_index.as_ref().expect("built for Creation"),
                            q[0],
                            grammar,
                            cx.plans,
                        ) {
                            Ok(found) => found.map(|q| q.id.clone()),
                            Err(limitation) => {
                                limitations.push((at, limitation));
                                None
                            }
                        }
                    } else {
                        None
                    };
                    push(at, Change::Creation { one: f.queries.len() <= 1, successor }, Vec::new());
                }
                Ok(false) => {}
                Err(limitation) => limitations.push((at, limitation)),
            },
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

pub fn apply<F: RefinableFinding, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
    findings: &mut [F],
) -> Vec<RefinementDecision> {
    apply_with_limitations(policy, cx, findings).0
}

pub fn apply_with_limitations<F: RefinableFinding, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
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

impl Decision {
    pub fn record<F: RefinableFinding>(&self, policy: Policy, finding: &F) -> RefinementDecision {
        use Change::*;
        let finding = finding.finding();
        let outcome = match &self.change {
            SourceHistory => RefinementOutcome::Historical {
                basis: HistoryBasis::SourceMarked,
                last_seen: finding.last_seen.clone(),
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
                last_seen: finding.last_seen.clone(),
                quiet_seconds: None,
            },
            Gone => RefinementOutcome::Historical {
                basis: HistoryBasis::TablesAbsent,
                last_seen: finding.last_seen.clone(),
                quiet_seconds: None,
            },
            Creation { .. } => RefinementOutcome::FixWithheld { basis: FixWithholdingBasis::StatementsStopped },
            IndexWork => RefinementOutcome::FixWithheld { basis: FixWithholdingBasis::InsufficientMeasuredWork },
            Verification => RefinementOutcome::HistoricalVerification,
        };
        RefinementDecision {
            rule: policy.id().into(),
            finding: Some(finding.id.to_string()),
            outcome,
            queries: self.queries.clone(),
            tables: self.tables.clone(),
        }
    }

    pub fn apply_state<F: RefinableFinding>(&self, f: &mut F) {
        let f = f.finding_mut();
        match &self.change {
            Change::SourceHistory => f.severity = Severity::Low,
            Change::LastSeen(last) => f.last_seen = last.clone(),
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

    pub fn render<F: RefinableFinding, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
        &self,
        cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
        f_entry: &mut F,
    ) {
        let s = &cx.snapshot;
        let f = f_entry.finding_mut();
        let successor = |id: &Option<String>, creation: bool| {
            id.as_deref().and_then(|id| s.workload?.query(id)).map(|q| {
                let handle = cx.query_handle(q);
                if creation {
                    t!("refine.lifecycle.successor_took_its_place", query = &q.id, handle = handle)
                } else {
                    t!("refine.lifecycle.successor_still_runs", query = &q.id, handle = handle)
                }
            })
        };
        let with_successor = |sentence: String, next: &Option<String>, creation: bool| match successor(next, creation) {
            Some(next) => [sentence, next].join(" "),
            None => sentence,
        };
        match &self.change {
            Change::SourceHistory | Change::LastSeen(_) | Change::MissingQueries(_) => {}
            Change::Once { one, slow_log } => {
                let window = s.workload.map(|w| w.window_phrase()).unwrap_or_default();
                let one = if *one { "yes" } else { "no" };
                let caveat = if *slow_log {
                    t!("refine.lifecycle.logged_once", one = one, window = window)
                } else {
                    t!("refine.lifecycle.ran_once", one = one, window = window)
                };
                f.caveats.insert(0, caveat);
                f.facts.portable_mut().nothing_to_check = None;
                super::prepend_verify_message(f_entry, culprit_model::message!("refine.lifecycle.ran_once_verify"));
            }
            Change::Quiet { seconds, last, one, by_first_scan } => {
                let (span, when) = (format::duration(seconds * 1000.0), format::short_when(last));
                let one = if *one { "yes" } else { "no" };
                let caveat = if *by_first_scan {
                    t!("refine.lifecycle.quiet_since_first_scan", one = one, span = span, when = when)
                } else {
                    t!("refine.lifecycle.quiet", one = one, span = span, when = when)
                };
                f.caveats.insert(0, caveat);
            }
            Change::Stopped { seconds, last, one, by_first_scan, successor: next } => {
                let span = format::duration(seconds * 1000.0);
                let one = if *one { "yes" } else { "no" };
                let caveat = if *by_first_scan {
                    t!(
                        "refine.lifecycle.stopped_since_first_scan",
                        one = one,
                        span = span,
                        when = format::short_when(last)
                    )
                } else {
                    t!(
                        "refine.lifecycle.stopped",
                        one = one,
                        last = last.get(..16).unwrap_or(last).replace('T', " "),
                        span = span
                    )
                };
                f.caveats.insert(0, with_successor(caveat, next, false));
            }
            Change::Gone => {
                f.facts.portable_mut().advice.running_totals_explained = false;
                f.facts.portable_mut().nothing_to_check = Some(NothingToCheck::Gone);
                super::replace_fix_summary_text(
                    f_entry,
                    t!("refine.lifecycle.gone_fix", n = self.tables.len(), tables = format::list(&self.tables)),
                );
                super::replace_verify_text(f_entry, vec![t!("refine.lifecycle.gone_verify")]);
            }
            Change::Creation { one, successor: next } => {
                if f.fix.is_some() {
                    let nothing = t!("refine.lifecycle.nothing_to_create", one = if *one { "yes" } else { "no" });
                    let replacement = with_successor(nothing, next, true);
                    super::replace_fix_summary_text(f_entry, replacement);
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
                super::replace_verify_text(f_entry, vec![t!("refine.lifecycle.index_candidate_verify")]);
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
                    t!("refine.lifecycle.verify_if_asked_again")
                } else if f.queries.len() <= 1 {
                    t!("refine.lifecycle.verify_if_it_runs_again")
                } else {
                    t!("refine.lifecycle.verify_if_they_run_again")
                };
                super::replace_verify_text(f_entry, vec![line]);
            }
        }
    }
}
