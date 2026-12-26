//! A server that only samples its sessions doesn't say how long a statement ran. Its samples still show when the
//! sessions of one statement were active for a large part of an hour, and far longer than before.
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, SavedHours, Scan, ScoreBasis, SharedCheck,
    Tense, Verdict, Wording, Words, evidence::requirements::Requirement, severity_score, share_score,
    workload_finding::number,
};
use culprit_model::{
    Fix, Result, Severity, Unit,
    finding::{Actionability, Category, Confidence, FindingFacts, QueryRef, Subject, SubjectKind},
    format, key, t,
    workload::{QueryStat, family::StatementId, sampled::SampledHour},
};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::SampledShare,
        Category::Queries,
        culprit_check_kit::who::SAMPLED_STATEMENT,
        &[Requirement::SampledHours],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.sampled_share.info.title"),
            description: culprit_model::t!("check.sampled_share.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.needs_hours = Some(SavedHours::SampledHours);
    declaration
});

/// Samples name a statement by the ID that its server gave it. Also names the rows that a finding rests on.
pub fn subject_key(statement: &StatementId) -> &str {
    match statement {
        StatementId::HashOnly { hash, .. } | StatementId::HashAndText { hash, .. } => hash,
        StatementId::Text { text_digest, .. } => text_digest,
    }
}

pub struct SampledShareDiagnosis;

pub struct SampledShare<'s> {
    hour: &'s SampledHour,
    /// The scan's own query with this ID, which has its text.
    query: Option<&'s QueryStat>,
}

impl Diagnosis for SampledShareDiagnosis {
    type Case<'s> = SampledShare<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    /// Which hours are worth a finding is decided where the hours are kept, with the limits of recorded work.
    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        Ok(scan.sampled_hours().iter().map(|hour| decision(scan, hour)).collect())
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: DECLARATION.category,
            severity: SEVERITY,
            confidence: Confidence::Medium,
            actionability: Actionability::NeedsAttention,
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        let named = match case.query {
            Some(query) => wording.query_handle_of(query).leading_words(),
            None => t!("check.sampled_share.by_id", id = format::name(subject_key(&case.hour.statement))),
        };
        words(case.hour, &named)
    }
}

culprit_check_kit::diagnose!(SampledShareDiagnosis);

const SEVERITY: Severity = Severity::Medium;

fn decision<'s>(scan: &Scan<'s>, hour: &'s SampledHour) -> Decision<SampledShare<'s>> {
    let id = subject_key(&hour.statement);
    let query = scan.application_queries().map(|(_, query)| query).find(|query| query.id == id);
    let score = share_score(hour.ratio()).min(100.0).max(severity_score(SEVERITY));
    Decision {
        subject_key: id.to_owned(),
        subject: Subject { kind: SubjectKind::Query, name: id.to_owned() },
        evidence: Evidence {
            metrics: vec![
                number(key!("check.sampled_share.metric.active"), hour.own.estimated_ms, Unit::Ms),
                number(key!("check.sampled_share.metric.samples"), f64::from(hour.own.samples), Unit::Count),
                number(key!("check.sampled_share.metric.share"), hour.ratio(), Unit::Ratio),
                number(key!("check.sampled_share.metric.before"), hour.earlier.highest, Unit::Ms),
            ],
            // Neither a share of measured time nor a time a day, so no other finding is ranked against it.
            impact: ImpactEvidence { score: ScoreBasis::Explicit(score), ..Default::default() },
            queries: query
                .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
                .into_iter()
                .collect(),
            ..Default::default()
        },
        facts: FindingFacts { sampled_hour: Some(Box::new(hour.clone())), ..Default::default() },
        rate_basis: Default::default(),
        tense: Tense::Historical,
        case: SampledShare { hour, query },
    }
}

fn words(hour: &SampledHour, named: &str) -> Words {
    let active = format::duration(hour.own.estimated_ms);
    let share = format::percent(hour.ratio());
    let mut summary = vec![
        t!(
            "check.sampled_share.summary.active",
            from = format::moment(hour.from.as_str()),
            active = &active,
            share = &share
        ),
        before(hour),
        t!("check.sampled_share.summary.estimate", samples = format::count(f64::from(hour.own.samples))),
    ];
    if !hour.is_whole() {
        summary.push(t!(
            "check.sampled_share.summary.watched",
            watched = format::duration(f64::from(hour.watched_seconds) * 1_000.0)
        ));
    }
    Words {
        title: t!("check.sampled_share.title", query = named, active = &active),
        summary: summary.join(" "),
        impact_label: t!("check.sampled_share.impact", share = &share),
        metric_labels: vec![
            t!("check.sampled_share.metric.active"),
            t!("check.sampled_share.metric.samples"),
            t!("check.sampled_share.metric.share"),
            t!("check.sampled_share.metric.before"),
        ],
        fix: Some(Fix { summary: t!("check.sampled_share.fix"), sql: None, cost: None }),
        verify: vec![t!("check.sampled_share.verify")],
        caveats: vec![t!("check.sampled_share.limit.node")],
        ..Default::default()
    }
}

fn before(hour: &SampledHour) -> String {
    let earlier = &hour.earlier;
    if earlier.highest > 0.0 {
        let highest = format::duration(earlier.highest);
        t!("check.sampled_share.summary.before", hours = earlier.hours, read = earlier.read, highest = highest)
    } else {
        t!("check.sampled_share.summary.new", hours = earlier.hours, read = earlier.read)
    }
}

#[cfg(test)]
mod tests;
