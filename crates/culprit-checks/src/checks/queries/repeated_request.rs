//! Statements a structured log correlates with requests that send them many times.

use std::sync::LazyLock;

use super::*;
use crate::evidence::{Observation, Requirement as Evidence};
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, MetricEvidence, MetricValue, Scan,
    Verdict, Wording, Words, evidence::Requirement,
};
use culprit_model::t;
use culprit_model::{CheckId, Engine, FindingFacts, MetricKey, Result};

const ID: &str = "repeated-request";
const MIN_REPEATED_REQUESTS: u32 = 3;
const MIN_CALLS_IN_ONE_REQUEST: u32 = 10;

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Queries);
    declaration.applicability = Applicability::Where(supported);
    declaration.capabilities = &[Capability::QueryLog];
    declaration.requires = &[Requirement::Observed(has_request_counts)];
    declaration
});

fn supported(engine: Engine) -> bool {
    engine.spec().check_support().btree_duplicate_or_fk
}

fn has_request_counts(scan: &Scan<'_>) -> bool {
    queries(scan).any(|query| query.requests.is_some())
}

fn queries<'s>(scan: &Scan<'s>) -> impl Iterator<Item = &'s culprit_model::workload::QueryStat> {
    scan.base().fields().workload.iter().flat_map(|workload| &workload.queries)
}

pub(super) struct RepeatedRequestDiagnosis;

impl Diagnosis for RepeatedRequestDiagnosis {
    type Case<'s> = RepeatedRequest<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        queries(scan)
            .filter_map(|query| {
                let requests = query.requests.as_ref()?;
                repeated(
                    &query.id,
                    requests.requests,
                    requests.repeated_requests,
                    requests.most_calls,
                    requests.sample_truncated,
                )
            })
            .map(|case| {
                let metrics = case
                    .metrics()
                    .into_iter()
                    .map(|(key, value)| {
                        Ok(MetricEvidence {
                            key: Some(MetricKey::parse(key)?),
                            value: MetricValue::Number { value: f64::from(value), unit: Unit::Count },
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(Decision {
                    subject_key: case.query_id.to_owned(),
                    subject: subject(SubjectKind::Query, case.query_id),
                    evidence: CheckEvidence { metrics, queries: vec![case.query_ref()], ..Default::default() },
                    facts: FindingFacts::default(),
                    rate_basis: Default::default(),
                    tense: Default::default(),
                    case,
                })
            })
            .collect()
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        verdict()
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(RepeatedRequestDiagnosis);

pub fn repeated_request_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.repeated_request.info.title"),
        category: DECLARATION.category,
        engines: engines.where_supported(|s| s.btree_duplicate_or_fk),
        requires: DECLARATION.capabilities.to_vec(),
        description: t!("check.repeated_request.info.description"),
    }
}

// Keep the legacy report entry while the upper pipeline still assembles Core findings.
check!(
    RepeatedRequestCheck: repeated_request_info, select = roster,
    decide = repeated_requests,
    render = repeated_request_finding,
    case<'s> = RepeatedRequest<'s>,
    evidence = &[Evidence::Observed(Observation::RequestCounts, &[])],
);

pub struct RepeatedRequest<'s> {
    query_id: &'s str,
    requests: u32,
    repeated_requests: u32,
    most_calls: u32,
    sample_truncated: bool,
}

impl RepeatedRequest<'_> {
    fn metrics(&self) -> [(&'static str, u32); 3] {
        [
            (culprit_core::key!("check.repeated_request.metric.requests"), self.requests),
            (culprit_core::key!("check.repeated_request.metric.repeated"), self.repeated_requests),
            (culprit_core::key!("check.repeated_request.metric.most_calls"), self.most_calls),
        ]
    }

    fn query_ref(&self) -> QueryRef {
        QueryRef { id: self.query_id.to_owned(), plan_node: None, note: None }
    }
}

fn repeated(
    query_id: &str,
    requests: u32,
    repeated_requests: u32,
    most_calls: u32,
    sample_truncated: bool,
) -> Option<RepeatedRequest<'_>> {
    (repeated_requests >= MIN_REPEATED_REQUESTS && most_calls >= MIN_CALLS_IN_ONE_REQUEST).then_some(RepeatedRequest {
        query_id,
        requests,
        repeated_requests,
        most_calls,
        sample_truncated,
    })
}

fn repeated_requests(s: &Snapshot) -> Vec<RepeatedRequest<'_>> {
    s.queries()
        .iter()
        .filter_map(|query| {
            let requests = query.requests.as_ref()?;
            repeated(
                &query.id,
                requests.requests,
                requests.repeated_requests,
                requests.most_calls,
                requests.sample_truncated,
            )
        })
        .collect()
}

fn verdict() -> Verdict {
    Verdict {
        severity: Severity::Low,
        confidence: Confidence::Medium,
        actionability: culprit_model::finding::Actionability::OptionalImprovement,
        category: Category::Queries,
    }
}

fn words(case: &RepeatedRequest<'_>) -> Words {
    // Counts as the log reader gives them, every digit.
    let repeated = case.repeated_requests.to_string();
    let mut summary = vec![
        t!(
            "check.repeated_request.summary.correlated",
            requests = case.requests.to_string(),
            calls = case.most_calls.to_string()
        ),
        t!("check.repeated_request.summary.not_proof"),
    ];
    if case.sample_truncated {
        summary.push(t!("check.repeated_request.summary.truncated"));
    }
    summary.push(t!("check.repeated_request.summary.hashed"));
    Words {
        title: t!("check.repeated_request.title", requests = repeated.clone()),
        summary: summary.join(" "),
        impact_label: t!("check.repeated_request.impact", requests = repeated),
        metric_labels: case.metrics().into_iter().map(|(key, _)| culprit_core::i18n::t(key, &[])).collect(),
        fix: Some(Fix { summary: t!("check.repeated_request.fix"), sql: None, cost: None }),
        verify: vec![t!("check.repeated_request.verify")],
        ..Default::default()
    }
}

fn repeated_request_finding(_: &Snapshot, case: RepeatedRequest<'_>) -> Finding {
    let verdict = verdict();
    let words = words(&case);
    let mut finding = finding(ID, case.query_id, verdict.category, subject(SubjectKind::Query, case.query_id));
    finding.title = words.title;
    finding.summary = words.summary;
    finding.severity = verdict.severity;
    finding.confidence = verdict.confidence;
    finding.actionability = verdict.actionability;
    finding.impact.score = base_score(verdict.severity);
    finding.impact.set_label(words.impact_label);
    finding.queries = vec![case.query_ref()];
    finding.metrics = case
        .metrics()
        .into_iter()
        .zip(words.metric_labels)
        .map(|((key, value), label)| Metric::new(label, f64::from(value), Unit::Count).keyed(key))
        .collect();
    finding.fix = words.fix;
    finding.verify = words.verify;
    finding
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repetition_requires_both_observed_counts() {
        assert!(repeated("q", 3, 2, 10, false).is_none());
        assert!(repeated("q", 3, 3, 9, false).is_none());
        let case = repeated("q", 5, 3, 10, true).unwrap();
        assert_eq!(case.metrics().map(|(_, value)| value), [5, 3, 10]);
        let result = RepeatedRequestDiagnosis.verdict(&case);
        assert_eq!(result.severity, Severity::Low);
        assert_eq!(result.confidence, Confidence::Medium);
    }
}
