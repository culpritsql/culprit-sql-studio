//! The semantic state of an absorption is computed before either finding's prose is composed.

use std::collections::BTreeSet;

use culprit_check_kit::evidence::query_is_history;
use culprit_check_kit::index_findings::score_for_share;
use culprit_check_kit::workload_finding::query_impact;
use culprit_model::finding::{Actionability, Impact, QueryRef, SubjectKind};
use culprit_model::refinement::{RefinementDecision, RefinementOutcome};
use culprit_model::workload::QueryStat;
use culprit_model::{Severity, format, key};

use super::{RefinableFinding, RefinePlan, RefineSnapshot, RefineTable, share_of_listed};

pub fn trace<F: RefinableFinding>(rule: &str, findings: &[F], from: usize, into: usize) -> RefinementDecision {
    let source = findings[from].finding();
    let target = findings[into].finding();
    RefinementDecision {
        rule: rule.into(),
        finding: Some(source.id.to_string()),
        outcome: RefinementOutcome::Absorbed { into: target.id.to_string() },
        queries: source.queries.iter().map(|r| r.id.clone()).collect(),
        tables: if source.subject.kind == SubjectKind::Table { vec![source.subject.name.clone()] } else { Vec::new() },
    }
}

pub struct Absorption<F> {
    pub from: usize,
    pub into: usize,
    pub source: F,
    impact: Impact,
    queries: Vec<QueryRef>,
    severity: Severity,
    last_seen: Option<String>,
    listed_share: Option<f64>,
}

impl<F: RefinableFinding> Absorption<F> {
    pub fn decide<P: RefinePlan, C, V, W, Tb: RefineTable>(
        s: &RefineSnapshot<'_, P, C, V, W, Tb>,
        findings: &[F],
        into: usize,
        from: usize,
    ) -> Self {
        let source = findings[from].clone();
        let source_ref = source.finding();
        let target = findings[into].finding();
        let history = source_ref.inactive
            || source_ref.actionability == Actionability::History
            || s.workload.is_some_and(|w| {
                source_ref
                    .queries
                    .iter()
                    .filter_map(|r| w.query(&r.id))
                    .any(|q| query_is_history(s.workload, q, !s.workload_absence_problem))
            });
        let of_listed = |f: &F| f.finding().impact.db_time_share.is_none() || share_of_listed(s.workload, f).is_some();
        let listed_share = if (target.impact.db_time_share.is_some() || source_ref.impact.db_time_share.is_some())
            && of_listed(&findings[into])
            && of_listed(&source)
        {
            s.workload.and_then(|w| {
                let ids: BTreeSet<_> = target.queries.iter().chain(&source_ref.queries).map(|r| &r.id).collect();
                let all: Option<Vec<_>> = ids.iter().map(|id| w.query(id)).collect();
                query_impact(w, &all?).map(|impact| impact.share)
            })
        } else {
            None
        };
        let mut queries = target.queries.clone();
        for q in &source_ref.queries {
            if let Some(existing) = queries.iter_mut().find(|r| r.id == q.id) {
                if existing.note.is_none() {
                    existing.note = q.note.clone();
                }
            } else {
                queries.push(q.clone());
            }
        }
        let mut impact = target.impact.clone();
        impact.score = impact.score.max(source_ref.impact.score);
        impact.db_time_share = match (impact.db_time_share, source_ref.impact.db_time_share) {
            (Some(a), Some(b)) => Some(listed_share.unwrap_or(a.max(b))),
            (None, None) => None,
            (a, b) => listed_share.or(a).or(b),
        };
        if let Some(share) = listed_share {
            impact.score = impact.score.max(score_for_share(share));
        }
        impact.time_ms_per_day = impact.time_ms_per_day.or(source_ref.impact.time_ms_per_day);
        let severity = if history { target.severity } else { target.severity.max(source_ref.severity) };
        let last_seen = target.last_seen.clone().max(source_ref.last_seen.clone());
        let listed_share = target.impact.db_time_share.and(listed_share);
        Self { from, into, source, impact, queries, severity, last_seen, listed_share }
    }

    pub fn apply_state(&self, findings: &mut [F]) {
        let target = findings[self.into].finding_mut();
        target.queries = self.queries.clone();
        target.impact = self.impact.clone();
        target.severity = self.severity;
        target.last_seen = self.last_seen.clone();
    }

    pub fn render(&self, findings: &mut [F], note: Option<String>) {
        let target = findings[self.into].finding_mut();
        if let Some(share) = self.listed_share
            && target.impact.label_key == key!("support.impact.share")
        {
            target.impact.set_keyed_label(key!("support.impact.share"), format::database_time_share(share));
        }
        if let Some(note) = note {
            for q in &self.source.finding().queries {
                if let Some(r) = target.queries.iter_mut().find(|r| r.id == q.id && r.note.is_none()) {
                    r.note = Some(note.clone());
                }
            }
        }
    }

    pub fn finish(self, findings: &mut Vec<F>) -> usize {
        findings.remove(self.from);
        if self.from < self.into { self.into - 1 } else { self.into }
    }
}

pub type CompleteQueries<'a, Query> = Option<Vec<&'a Query>>;

pub fn complete_queries<'a, F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    s: &RefineSnapshot<'a, P, C, V, W, Tb>,
    f: &F,
) -> CompleteQueries<'a, QueryStat<P, C, V, W>> {
    let w = s.workload?;
    f.finding().queries.iter().map(|r| w.query(&r.id)).collect()
}
