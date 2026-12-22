//! Trial check: a statement that ran at least a million times in its recorded period.

use std::sync::LazyLock;

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, MetricEvidence, MetricValue, Scan, Verdict, Wording,
    Words,
    evidence::requirements::{QueryMeasure, Requirement},
};
use culprit_model::finding::{Actionability, Category, Confidence, QueryRef, Subject, SubjectKind};
use culprit_model::{CheckId, FindingFacts, MetricKey, Result, Severity, Unit, t};

const OFTEN_RUNS: f64 = 1_000_000.0;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    CheckDecl::new(
        CheckId::parse("trial-often-run").expect("declared check ID"),
        Category::Queries,
        &[Requirement::Query(QueryMeasure::Work)],
        || culprit_check_kit::CheckText {
            title: t!("check.trial_often_run.info.title"),
            description: t!("check.trial_often_run.info.description"),
        },
    )
});

pub struct TrialOftenRunDiagnosis;

pub struct OftenRun<'s> {
    query: &'s str,
}

impl Diagnosis for TrialOftenRunDiagnosis {
    type Case<'s> = OftenRun<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let queries = scan.base().fields().workload.iter().flat_map(|workload| &workload.queries);
        queries
            .filter(|query| often(query.executions))
            .map(|query| {
                Ok(Decision {
                    subject_key: query.id.clone(),
                    subject: Subject { kind: SubjectKind::Query, name: query.id.clone() },
                    evidence: CheckEvidence {
                        metrics: vec![MetricEvidence {
                            key: Some(MetricKey::parse(culprit_model::key!("check.trial_often_run.metric.runs"))?),
                            value: MetricValue::Number { value: query.executions, unit: Unit::Count },
                        }],
                        queries: vec![QueryRef { id: query.id.clone(), plan_node: None, note: None }],
                        ..Default::default()
                    },
                    facts: FindingFacts::default(),
                    rate_basis: Default::default(),
                    tense: Default::default(),
                    case: OftenRun { query: &query.id },
                })
            })
            .collect()
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: Actionability::OptionalImprovement,
            category: Category::Queries,
        }
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        Words {
            title: t!("check.trial_often_run.title", query = case.query),
            summary: t!("check.trial_often_run.summary"),
            impact_label: t!("check.trial_often_run.impact"),
            metric_labels: vec![t!("check.trial_often_run.metric.runs")],
            verify: vec![t!("check.trial_often_run.verify")],
            ..Default::default()
        }
    }
}

culprit_check_kit::diagnose!(TrialOftenRunDiagnosis);

fn often(runs: f64) -> bool {
    runs.is_finite() && runs >= OFTEN_RUNS
}

#[cfg(test)]
mod tests {
    use culprit_check_kit::test_support::ScanFixture;

    use super::*;
    use crate::test_scan::{assert_reports, findings};

    #[test]
    fn a_statement_that_ran_a_million_times_is_reported() {
        let fixture = ScanFixture::healthy()
            .query("poll", "SELECT state FROM app.jobs WHERE id = 7", |query| query.executions = OFTEN_RUNS)
            .admit();
        assert_reports("trial-often-run:poll", Severity::Low, findings(&fixture, &TrialOftenRunDiagnosis));
    }

    #[test]
    fn the_threshold_is_inclusive_and_needs_a_measurement() {
        assert!(often(OFTEN_RUNS));
        assert!(!often(OFTEN_RUNS - 1.0));
        assert!(!often(f64::NAN));
    }
}
