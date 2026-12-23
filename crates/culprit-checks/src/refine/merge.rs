//! The semantic state of an absorption is computed before either finding's prose is composed.

use std::collections::BTreeSet;

use culprit_check_kit::index_findings::score_for_share;
use culprit_model::finding::{Actionability, Impact, QueryRef, SubjectKind};
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::refinement::{RefinementDecision, RefinementOutcome};
use culprit_model::{Severity, UtcInstant, key, message};

use super::{PortableFacts, RefinableFinding, RefinePlan, RefineSnapshot, RefineTable};

pub fn trace<F: RefinableFinding>(rule: &str, findings: &[F], from: usize, into: usize) -> RefinementDecision {
    let source = findings[from].finding();
    let target = findings[into].finding();
    RefinementDecision {
        rule: rule.into(),
        finding: source.id.to_string(),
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
    last_seen: Option<UtcInstant>,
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
            || source_ref.queries.iter().filter_map(|r| s.statements.query(&r.id)).any(|q| s.statements.is_history(q));
        let of_listed = |f: &F| f.finding().impact.db_time_share.is_none() || s.share_of_listed(f).is_some();
        let listed_share = if (target.impact.db_time_share.is_some() || source_ref.impact.db_time_share.is_some())
            && of_listed(&findings[into])
            && of_listed(&source)
        {
            let ids: BTreeSet<_> = target.queries.iter().chain(&source_ref.queries).map(|r| r.id.as_str()).collect();
            s.statements.share(ids.into_iter())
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

    pub fn render(&self, findings: &mut [F], note: Option<Message>) {
        let target = findings[self.into].finding_mut();
        let messages = &mut target.facts.portable_mut().messages;
        // The source's caveats, labels and notes may move here.
        messages.other.extend_from_slice(&self.source.facts().messages.other);
        if let Some(share) = self.listed_share
            && target.impact.label_key == key!("support.impact.share")
        {
            let label = messages.say(message!("support.impact.share", share = MessageValue::Percent(share)));
            target.impact.set_keyed_label(key!("support.impact.share"), label);
        }
        if let Some(note) = note.map(|note| messages.say(note)) {
            for q in &self.source.finding().queries {
                if let Some(r) = target.queries.iter_mut().find(|r| r.id == q.id && r.note.is_none()) {
                    r.note = Some(note.clone());
                }
            }
        }
    }

    pub fn finish(self, findings: &mut Vec<F>) {
        findings.remove(self.from);
    }
}

#[cfg(test)]
mod tests;
