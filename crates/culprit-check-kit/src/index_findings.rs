//! Decision and metric inputs shared by index diagnoses.

use crate::{
    Decision, Evidence, ImpactEvidence, MetricEvidence, MetricValue, ScoreBasis, Tense, Verdict, Words,
    evidence::RateBasis,
};
use culprit_model::finding::{Actionability, Category, Confidence, Subject};
use culprit_model::{FindingFacts, MetricKey, Severity, Unit, i18n::Message};

pub struct IndexDecision {
    subject_key: String,
    subject: Subject,
    pub facts: FindingFacts,
    pub evidence: Evidence,
    pub severity: Severity,
    pub confidence: Confidence,
    pub actionability: Actionability,
    pub rate_basis: RateBasis,
    pub tense: Tense,
    pub metrics: Vec<IndexMetric>,
}

impl IndexDecision {
    pub fn new(key: impl Into<String>, subject: Subject) -> Self {
        Self {
            subject_key: key.into(),
            subject,
            facts: FindingFacts::default(),
            evidence: Evidence::default(),
            severity: Severity::Low,
            confidence: Confidence::Medium,
            actionability: Actionability::default(),
            rate_basis: RateBasis::Unknown,
            tense: Tense::Current,
            metrics: Vec::new(),
        }
    }

    pub fn set_query_impact(&mut self, share: f64, time_ms_per_day: Option<f64>) {
        self.evidence.impact =
            ImpactEvidence { score: ScoreBasis::DatabaseTimeShare(share), db_time_share: Some(share), time_ms_per_day };
    }

    pub fn finish<C>(mut self, value: C) -> Decision<IndexCase<C>> {
        let (metrics, labels) = self.metrics.into_iter().map(|metric| (metric.evidence, metric.label)).unzip();
        self.evidence.metrics = metrics;
        Decision {
            case: IndexCase {
                value,
                verdict: Verdict {
                    severity: self.severity,
                    confidence: self.confidence,
                    actionability: self.actionability,
                    category: Category::Indexes,
                },
                labels,
            },
            subject_key: self.subject_key,
            subject: self.subject,
            evidence: self.evidence,
            facts: self.facts,
            rate_basis: self.rate_basis,
            tense: self.tense,
        }
    }
}

pub struct IndexCase<C> {
    pub value: C,
    pub verdict: Verdict,
    labels: Vec<Message>,
}

impl<C> IndexCase<C> {
    pub fn words(&self, word: impl FnOnce(&C) -> Words) -> Words {
        let mut words = word(&self.value);
        words.metric_labels = self.labels.iter().map(Message::render).collect();
        words
    }
}

pub struct IndexMetric {
    evidence: MetricEvidence,
    label: Message,
}

impl IndexMetric {
    pub fn said(key: culprit_model::i18n::CatalogKey<'static>, value: f64, unit: Unit) -> Self {
        Self::keyed(key, MetricValue::Number { value, unit })
    }

    pub fn said_text(key: culprit_model::i18n::CatalogKey<'static>, value: String) -> Self {
        Self::keyed(key, MetricValue::Text(value))
    }

    fn keyed(key: culprit_model::i18n::CatalogKey<'static>, value: MetricValue) -> Self {
        Self {
            evidence: MetricEvidence {
                key: Some(MetricKey::parse(culprit_model::i18n::catalog_key_text(key)).expect("literal metric key")),
                value,
            },
            label: Message::catalog(key, &[]),
        }
    }

    pub fn unkeyed(label: Message, value: f64, unit: Unit) -> Self {
        Self { evidence: MetricEvidence { key: None, value: MetricValue::Number { value, unit } }, label }
    }
}
