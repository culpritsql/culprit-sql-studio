//! Wording is a final presentation operation with access only to display fields, never policy state or executable SQL.

use std::collections::BTreeSet;

use culprit_check_kit::workload_finding::{query_cost_context, query_impact};
use culprit_model::finding::{FindingRole, SubjectKind};
use culprit_model::refinement::{PresentationAspect, RefinementDecision, RefinementOutcome};
use culprit_model::t;

use super::{RefinableFinding, RefineContext, RefinePlan, RefineTable, database_prefix};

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
}

impl<'a> Prose<'a> {
    fn from_finding<F: RefinableFinding>(f: &'a mut F) -> Self {
        let f = f.finding_mut();
        Self {
            title: &mut f.title,
            summary: &mut f.summary,
            impact_label: &mut f.impact.label,
            caveats: &mut f.caveats,
            verify: &mut f.verify,
            fix_summary: f.fix.as_mut().map(|fix| &mut fix.summary),
        }
    }
}

enum Change {
    Cost { cost: String, title: Option<String>, direct: bool },
    Activity { runs: String, incomplete: bool },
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
                    *prose.title = title.clone();
                }
                let lead = if *direct {
                    t!("refine.presentation.cost", cost = cost)
                } else {
                    t!("refine.presentation.cost_of_the_statements", cost = cost)
                };
                *prose.summary = [lead, std::mem::take(prose.summary)].join(" ");
                if *direct {
                    *prose.impact_label = cost.clone();
                }
            }
            Self::Activity { runs, incomplete } => {
                let coverage = if *incomplete {
                    t!("refine.presentation.activity_incomplete")
                } else {
                    t!("refine.presentation.activity_counted")
                };
                prose.summary.push(' ');
                prose.summary.push_str(&[t!("refine.presentation.latest_activity", runs = runs), coverage].join(" "));
            }
            Self::Names { prefix, replacement } => {
                *prose.title = prose.title.replace(prefix, replacement);
                *prose.summary = prose.summary.replace(prefix, replacement);
                for line in prose.verify.iter_mut().chain(prose.caveats.iter_mut()) {
                    *line = line.replace(prefix, replacement);
                }
                if let Some(summary) = prose.fix_summary {
                    *summary = summary.replace(prefix, replacement);
                }
            }
            Self::Caveats { replacement } => *prose.caveats = replacement.clone(),
        }
    }
}

fn decide<F: RefinableFinding, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
    findings: &[F],
) -> Vec<Decision> {
    let s = &cx.snapshot;
    let mut out = Vec::new();
    for (at, f_entry) in findings.iter().enumerate() {
        let f = f_entry.finding();
        let f_facts = f_entry.facts();
        match policy {
            Policy::AbsoluteCost if !f.inactive && f.impact.db_time_share.is_some() => {
                let Some(w) = s.workload else {
                    continue;
                };
                let Some(mut queries) = f.queries.iter().map(|r| w.query(&r.id)).collect::<Option<Vec<_>>>() else {
                    continue;
                };
                queries.sort_by(|a, b| a.id.cmp(&b.id));
                queries.dedup_by(|a, b| a.id == b.id);
                let same_share = query_impact(w, &queries)
                    .zip(f.impact.db_time_share)
                    .is_some_and(|(impact, share)| (impact.share - share).abs() < 1e-9);
                if same_share && let Some(cost) = query_cost_context(Some(w), &queries) {
                    let title = f
                        .impact
                        .db_time_share
                        .filter(|_| f_facts.refine_role == Some(FindingRole::HeavyQuery))
                        .zip(queries.iter().find(|q| q.id == f.subject.name))
                        .and_then(|(share, q)| cx.host.title_with_cost.and_then(|render| render(&q.id, share, &cost)));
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
                    out.push(Decision {
                        at,
                        change: Change::Activity { runs: activity.runs_phrase(), incomplete: activity.incomplete },
                    });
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

pub fn apply<F: RefinableFinding, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
    findings: &mut [F],
) -> Vec<RefinementDecision> {
    let decisions = decide(policy, cx, findings);
    let trace = decisions
        .iter()
        .map(|d| {
            let entry = findings[d.at].finding();
            RefinementDecision {
                rule: policy.id().into(),
                finding: Some(entry.id.to_string()),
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
