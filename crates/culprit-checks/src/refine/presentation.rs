//! Wording is a final presentation operation with access only to display fields, never policy state or executable SQL.

use std::collections::BTreeSet;

use crate::heavy_query::ExaminedWait;
use culprit_check_kit::workload_finding::query_cost;
use culprit_model::finding::{FindingMessages, FindingRole, SubjectKind};
use culprit_model::i18n::{Message, recipe};
use culprit_model::refinement::{PresentationAspect, RefinementDecision, RefinementOutcome};
use culprit_model::workload::QueryStat;

use super::{
    PortableFacts, RefinableFinding, RefineContext, RefinePlan, RefineTable, append_summary_parts, database_prefix,
    prepend_summary_parts, replace_title_parts,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    AbsoluteCost,
    Names,
    Caveats,
}

impl Policy {
    pub fn id(self) -> &'static str {
        match self {
            Self::AbsoluteCost => "absolute-query-cost",
            Self::Names => "database-naming",
            Self::Caveats => "repeated-caveats",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::AbsoluteCost => "query evidence leads with absolute cost and period",
            Self::Names => "names without the database",
            Self::Caveats => "identical complete caveats are shown once",
        }
    }
}

struct Prose<'a> {
    title: &'a mut String,
    summary: &'a mut String,
    impact_label: &'a mut String,
    caveats: &'a mut Vec<String>,
    verify: &'a mut Vec<String>,
    fix_summary: Option<&'a mut String>,
    messages: &'a mut FindingMessages,
}

impl<'a> Prose<'a> {
    /// Keep a display name and its recorded message arguments in sync.
    fn replace_prefix(self, prefix: &str, replacement: &str) {
        for line in
            [self.title, self.summary].into_iter().chain(self.verify).chain(self.caveats).chain(self.fix_summary)
        {
            *line = line.replace(prefix, replacement);
        }
        let messages = self.messages;
        for recorded in [&mut messages.title, &mut messages.summary, &mut messages.fix_summary]
            .into_iter()
            .flatten()
            .chain(&mut messages.verify)
            .chain(&mut messages.other)
        {
            recorded.replace_text(prefix, replacement);
        }
    }

    fn from_finding<F: RefinableFinding>(f: &'a mut F) -> Self {
        let f = f.finding_mut();
        Self {
            title: &mut f.title,
            summary: &mut f.summary,
            impact_label: &mut f.impact.label,
            caveats: &mut f.caveats,
            verify: &mut f.verify,
            fix_summary: f.fix.as_mut().map(|fix| &mut fix.summary),
            messages: &mut f.facts.portable_mut().messages,
        }
    }
}

enum Change {
    Cost { cost: Message, title: Option<Message>, direct: bool },
    Activity { runs: Message, incomplete: bool },
    Names { prefix: String, replacement: String },
    Caveats { replacement: Vec<String> },
}

struct Decision {
    at: usize,
    change: Change,
}

impl Change {
    fn aspect(&self) -> PresentationAspect {
        match self {
            Self::Cost { .. } => PresentationAspect::AbsoluteCost,
            Self::Activity { .. } => PresentationAspect::ObservedActivity,
            Self::Names { .. } => PresentationAspect::DatabaseNaming,
            Self::Caveats { .. } => PresentationAspect::RepeatedCaveats,
        }
    }

    fn render(&self, prose: Prose<'_>) {
        match self {
            Self::Cost { cost, title, direct } => {
                if let Some(title) = title {
                    replace_title_parts(prose.title, prose.messages, title.clone());
                }
                let lead = if *direct {
                    culprit_model::message!("refine.presentation.cost", cost = cost.clone())
                } else {
                    culprit_model::message!("refine.presentation.cost_of_the_statements", cost = cost.clone())
                };
                prepend_summary_parts(prose.summary, prose.messages, lead);
                if *direct {
                    *prose.impact_label = prose.messages.say(cost.clone());
                }
            }
            Self::Activity { runs, incomplete } => {
                let coverage = if *incomplete {
                    culprit_model::message!("refine.presentation.activity_incomplete")
                } else {
                    culprit_model::message!("refine.presentation.activity_counted")
                };
                let activity = Message::paragraph(vec![
                    culprit_model::message!("refine.presentation.latest_activity", runs = runs.clone()),
                    coverage,
                ]);
                append_summary_parts(prose.summary, prose.messages, activity);
            }
            Self::Names { prefix, replacement } => prose.replace_prefix(prefix, replacement),
            Self::Caveats { replacement } => *prose.caveats = replacement.clone(),
        }
    }
}

const SHARE_TOLERANCE: f64 = 1e-9;

fn cost_title<F, P: RefinePlan, C, V, W: ExaminedWait, Tb: RefineTable>(
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    query: &QueryStat<P, C, V, W>,
    share: f64,
    cost: &Message,
) -> Option<Message> {
    let rules = cx.host.statement_rules?;
    let statements = &cx.snapshot.statements;
    let workload = statements.workload?;
    if (workload.statement_share(query).min(1.0) - share).abs() >= SHARE_TOLERANCE {
        return None;
    }
    let input = query.plan.as_ref().and_then(|plan| plan.admitted_input(cx.plans));
    let stopped = culprit_check_kit::evidence::query_stopped(workload, query, statements.complete).is_some();
    crate::heavy_query::title_with_cost(
        cost,
        query,
        recipe(|| rules.query_handle_of(query, cx.profile.grammar()).leading_words()),
        cx.profile,
        input,
        cx.host.history.wait_source(workload.kind()),
        stopped,
    )
}

fn decide<F: RefinableFinding, P: RefinePlan, C, V, W: ExaminedWait, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &[F],
) -> Vec<Decision> {
    let s = &cx.snapshot;
    let mut out = Vec::new();
    for (at, f_entry) in findings.iter().enumerate() {
        let f = f_entry.finding();
        let f_facts = f_entry.facts();
        match policy {
            Policy::AbsoluteCost if !f.inactive && f.impact.db_time_share.is_some() => {
                let Some(w) = s.statements.workload else {
                    continue;
                };
                let Some(mut queries) = s.complete_queries(f_entry) else {
                    continue;
                };
                queries.sort_by(|a, b| a.id.cmp(&b.id));
                queries.dedup_by(|a, b| a.id == b.id);
                if let Some(measured) = query_cost(w, &queries)
                    && f.impact.db_time_share.is_some_and(|share| (measured.share - share).abs() < SHARE_TOLERANCE)
                    && let Some(cost) = measured.amount
                {
                    let title = f
                        .impact
                        .db_time_share
                        .filter(|_| f_facts.refine_role == Some(FindingRole::HeavyQuery))
                        .zip(queries.iter().find(|q| q.id == f.subject.name))
                        .and_then(|(share, q)| cost_title(cx, q, share, &cost));
                    let direct = matches!(
                        f_facts.refine_role,
                        Some(
                            FindingRole::HeavyQuery
                                | FindingRole::ChattyQuery
                                | FindingRole::MissingIndex
                                | FindingRole::FilteredScan
                        )
                    );
                    out.push(Decision { at, change: Change::Cost { cost, title, direct } });
                }
                if f.subject.kind == SubjectKind::Query
                    && let [q] = queries.as_slice()
                    && let Some(activity) = w.observed_activity(q)
                {
                    let runs =
                        recipe(|| w.observed_activity(q).map(|activity| activity.runs_phrase()).unwrap_or_default());
                    out.push(Decision { at, change: Change::Activity { runs, incomplete: activity.incomplete } });
                }
            }
            Policy::Names if cx.profile.strips_bracketed_database_prefix() && !s.server.database.is_empty() => {
                let Some((prefix, replacement)) = database_prefix(&s.server.database, cx.profile.grammar()) else {
                    continue;
                };
                let texts = std::iter::once(&f.title)
                    .chain(std::iter::once(&f.summary))
                    .chain(&f.verify)
                    .chain(&f.caveats)
                    .chain(f.fix.iter().map(|fix| &fix.summary));
                if texts.into_iter().any(|text| text.contains(&prefix)) {
                    out.push(Decision { at, change: Change::Names { prefix, replacement } });
                }
            }
            Policy::Caveats if !f.caveats.is_empty() => {
                // Presentation may discard an identical complete message, never infer or cut sentences from prose.
                let mut said: BTreeSet<&str> =
                    std::iter::once(f.summary.as_str()).chain(f.fix.iter().map(|fix| fix.summary.as_str())).collect();
                let replacement: Vec<_> =
                    f.caveats.iter().filter(|caveat| said.insert(caveat.as_str())).cloned().collect();
                if replacement != f.caveats {
                    out.push(Decision { at, change: Change::Caveats { replacement } });
                }
            }
            _ => {}
        }
    }
    out
}

pub fn apply<F: RefinableFinding, P: RefinePlan, C, V, W: ExaminedWait, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &mut [F],
) -> Vec<RefinementDecision> {
    let decisions = decide(policy, cx, findings);
    let trace = decisions
        .iter()
        .map(|d| {
            let entry = findings[d.at].finding();
            RefinementDecision {
                rule: policy.id().into(),
                finding: entry.id.to_string(),
                outcome: RefinementOutcome::Presentation { aspect: d.change.aspect() },
                queries: entry.queries.iter().map(|r| r.id.clone()).collect(),
                tables: Vec::new(),
            }
        })
        .collect();
    for d in decisions {
        d.change.render(Prose::from_finding(&mut findings[d.at]));
    }
    trace
}

#[cfg(test)]
mod tests;
