//! Statements a structured log correlates with requests that repeatedly send them.

use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, MetricEvidence, MetricValue, Scan,
    SharedCheck, Verdict, Wording, Words,
    evidence::requirements::{Observation, Requirement},
};
use culprit_model::finding::{Category, Confidence, QueryRef, Subject, SubjectKind};
use culprit_model::{Capability, FindingFacts, Fix, MetricKey, Result, Severity, Unit, format, t};

const MIN_REPEATED_REQUESTS: u32 = 3;

fn queries<'s>(scan: &Scan<'s>) -> impl Iterator<Item = &'s culprit_model::workload::QueryStat> {
    scan.base().fields().workload.iter().flat_map(|workload| &workload.queries)
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::RepeatedRequest,
        Category::Queries,
        culprit_check_kit::who::MEASURED_STATEMENT,
        &[Requirement::Observed(Observation::RequestCounts, &[])],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.repeated_request.info.title"),
            description: culprit_model::t!("check.repeated_request.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.capabilities = &[Capability::QueryLog];
    declaration.work = Some(culprit_model::workload::share::WorkMeasure::Calls);
    declaration
});

pub struct RepeatedRequestDiagnosis;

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
                    subject: Subject { kind: SubjectKind::Query, name: case.query_id.into() },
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

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, wording.profile())
    }
}

culprit_check_kit::diagnose!(RepeatedRequestDiagnosis);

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
            (culprit_model::key!("check.repeated_request.metric.requests"), self.requests),
            (culprit_model::key!("check.repeated_request.metric.repeated"), self.repeated_requests),
            (culprit_model::key!("check.repeated_request.metric.most_calls"), self.most_calls),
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
    (repeated_requests >= MIN_REPEATED_REQUESTS && culprit_model::workload::RequestEvidence::is_repeated(most_calls))
        .then_some(RepeatedRequest { query_id, requests, repeated_requests, most_calls, sample_truncated })
}

fn verdict() -> Verdict {
    Verdict {
        severity: Severity::Low,
        confidence: Confidence::Medium,
        actionability: culprit_model::finding::Actionability::OptionalImprovement,
        category: Category::Queries,
    }
}

fn words(case: &RepeatedRequest<'_>, profile: &culprit_model::Profile) -> Words {
    // Counts as the log reader gives them, every digit.
    let repeated = format::digits(case.repeated_requests.to_string());
    let mut summary = vec![
        t!(
            "check.repeated_request.summary.correlated",
            requests = format::digits(case.requests.to_string()),
            calls = format::digits(case.most_calls.to_string())
        ),
        t!("check.repeated_request.summary.not_proof"),
    ];
    if case.sample_truncated {
        summary.push(t!("check.repeated_request.summary.truncated"));
    }
    summary.push(t!("check.repeated_request.summary.hashed"));
    let mut fix = vec![t!("check.repeated_request.fix")];
    if profile.is_file_engine() {
        fix.push(t!("check.repeated_request.fix.file"));
    }
    Words {
        title: t!("check.repeated_request.title", requests = repeated.clone()),
        summary: summary.join(" "),
        impact_label: t!("check.repeated_request.impact", requests = repeated),
        metric_labels: case.metrics().into_iter().map(|(key, _)| culprit_model::i18n::t(key, &[])).collect(),
        fix: Some(Fix { summary: fix.join(" "), sql: None, cost: None }),
        verify: vec![t!("check.repeated_request.verify")],
        ..Default::default()
    }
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
        let result = verdict();
        assert_eq!(result.severity, Severity::Low);
        assert_eq!(result.confidence, Confidence::Medium);
    }
}
