//! Adapter for the index diagnoses during the split between portable and native catalog evidence.

use crate::{CheckEngines, CheckPlans, EngineAccess, Finding, IndexStat, SnapshotDraft as Snapshot};
use culprit_check_kit::{
    self as kit, CheckDecl, Decision, Evidence, ImpactEvidence, MetricEvidence, MetricValue, Scan, ScoreBasis, Tense,
    Verdict, Words, evidence::RateBasis,
};
use culprit_model::finding::{Actionability, Category, Confidence, Subject};
use culprit_model::{EngineRefusal, FindingFacts, MetricKey, i18n::Message};
use culprit_model::{Metric, Severity, Unit};

pub(crate) fn index_subject_key(index: &IndexStat) -> String {
    format!("{}.{}.{}", index.schema, index.table, index.name)
}

pub(crate) fn index_columns_subject_key(table: &str, columns: &[String]) -> String {
    format!("{table}({})", columns.join(","))
}

/// The admitted companions belong to the same scan as the portable facts. They supply native index shape,
/// complete read-member scope and attached plan admission to decision code only.
#[derive(Clone, Copy)]
pub struct IndexEvidence<'s>(&'s crate::analysis::portable::ScanInputs<'s>);

impl<'s> IndexEvidence<'s> {
    pub(crate) fn from_inputs(inputs: &'s crate::analysis::portable::ScanInputs<'s>) -> Self {
        Self(inputs)
    }

    pub(crate) fn for_scan(self, scan: &Scan<'_>) -> kit::Result<(&'s Snapshot, EngineAccess, CheckPlans<'s>)> {
        let source = self.0.source();
        let snapshot = source.wire();
        let base = scan.base().fields();
        if !std::ptr::eq(scan.base(), self.0.base())
            || base.id.as_str() != snapshot.id.as_str()
            || base.taken_at.as_str() != snapshot.taken_at.as_str()
            || base.identity != snapshot.identity
            || scan.engine().id() != source.engine().id()
            || !std::ptr::eq(scan.engine().spec(), source.engine().spec())
        {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok((snapshot, EngineAccess::admitted(source.engine()), CheckEngines::Admitted(source.roster()).plans()))
    }
}

pub(crate) struct IndexDecision {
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

    pub fn set_query_impact(&mut self, impact: &crate::analysis::support::QueryImpact) {
        self.evidence.impact = ImpactEvidence {
            score: ScoreBasis::DatabaseTimeShare(impact.share),
            db_time_share: Some(impact.share),
            time_ms_per_day: impact.per_day_ms,
        };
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

pub(crate) struct IndexMetric {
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

pub(crate) fn legacy_finding<C>(
    declaration: &CheckDecl,
    decision: Decision<IndexCase<C>>,
    word: impl FnOnce(&C) -> Words,
) -> Finding {
    let words = decision.case.words(word);
    let verdict = decision.case.verdict;
    let evidence = decision.evidence;
    let mut facts = decision.facts;
    declaration.apply_facts(&mut facts);
    let mut finding = crate::analysis::support::finding_with_facts(
        &declaration.id,
        &decision.subject_key,
        verdict.category,
        decision.subject,
        facts,
    );
    finding.severity = verdict.severity;
    finding.confidence = verdict.confidence;
    finding.actionability = verdict.actionability;
    finding.queries = evidence.queries;
    finding.verification_basis = evidence.verification_basis;
    finding.inactive = evidence.inactive;
    finding.last_seen = evidence.last_seen.map(|at| at.as_str().to_owned());
    finding.impact.score = match evidence.impact.score {
        ScoreBasis::Severity => crate::analysis::support::base_score(verdict.severity),
        ScoreBasis::DatabaseTimeShare(share) => crate::analysis::support::score_for_share(share),
        ScoreBasis::Explicit(score) => score,
    };
    finding.impact.db_time_share = evidence.impact.db_time_share;
    finding.impact.time_ms_per_day = evidence.impact.time_ms_per_day;
    finding.impact.set_keyed_label(&words.impact_label_key, words.impact_label);
    finding.metrics = evidence
        .metrics
        .into_iter()
        .zip(words.metric_labels)
        .map(|(metric, label)| {
            let mut value = match metric.value {
                MetricValue::Number { value, unit } => Metric::new(label, value, unit),
                MetricValue::Text(text) => Metric::text(label, text),
            };
            if let Some(key) = metric.key {
                value = value.keyed(key.as_str());
            }
            value
        })
        .collect();
    finding.title = words.title;
    finding.summary = words.summary;
    finding.fix = words.fix;
    finding.verify = words.verify;
    finding.caveats = words.caveats;
    finding
}

/// The pre-assembly registry and the kit share the same decisions, verdicts and wording functions.
macro_rules! index_diagnosis {
    ($check:ident, $case:ident, $declaration:ident, $select:ident, $decide:ident, $word:ident, $policy:ident) => {
        pub struct $check<'s> {
            evidence: $crate::analysis::indexes::IndexEvidence<'s>,
            declaration: culprit_check_kit::CheckDecl,
        }

        impl<'s> $check<'s> {
            pub fn bind(evidence: $crate::analysis::indexes::IndexEvidence<'s>) -> Self {
                Self { evidence, declaration: $declaration() }
            }
        }

        impl<'e> culprit_check_kit::Diagnosis for $check<'e> {
            type Case<'s> = $crate::analysis::checks::indexes::diagnosis::IndexCase<$case<'e>>;

            fn declaration(&self) -> &culprit_check_kit::CheckDecl {
                &self.declaration
            }

            fn decide<'s>(
                &self, scan: &culprit_check_kit::Scan<'s>,
            ) -> culprit_check_kit::Result<Vec<culprit_check_kit::Decision<Self::Case<'s>>>> {
                let (snapshot, access, plans) = self.evidence.for_scan(scan)?;
                Ok(index_diagnosis!(@select $select, snapshot, access, plans, $policy)
                    .into_iter().map(|case| $decide(snapshot, case)).collect())
            }

            fn verdict(&self, case: &Self::Case<'_>) -> culprit_check_kit::Verdict {
                case.verdict
            }

            fn word(&self, wording: &culprit_check_kit::Wording<'_>, case: &Self::Case<'_>) -> culprit_check_kit::Words {
                case.words(|value| index_diagnosis!(@word $word, value, wording, $policy))
            }
        }

        culprit_check_kit::diagnose!($check<'_>);
    };
    (@word $word:ident, $case:ident, $wording:ident, plans_ddl) => {
        $word($case, Some($wording))
    };
    (@word $word:ident, $case:ident, $wording:ident, $policy:ident) => {
        { let _ = $wording; $word($case) }
    };
    (@select $select:ident, $snapshot:ident, $access:ident, $plans:ident, admitted) => {
        { let _ = $plans; $select($snapshot, $access) }
    };
    (@select $select:ident, $snapshot:ident, $access:ident, $plans:ident, $policy:ident) => {
        $select($snapshot, $access, $plans)
    };
}
pub(crate) use index_diagnosis;

pub(crate) fn set_label(words: &mut Words, label: String) {
    words.impact_label = label;
    words.impact_label_key.clear();
}

pub(crate) fn share_words(words: &mut Words, impact: &crate::analysis::support::QueryImpact) {
    words.impact_label = crate::analysis::support::share_label(impact.share);
    words.impact_label_key = culprit_model::i18n::catalog_key_text(crate::key!("support.impact.share")).into();
}

fn source_established(scan: &Scan<'_>, source: &str) -> bool {
    culprit_model::coverage::source_outcome(&scan.base().fields().sources, source).is_some_and(|outcome| {
        matches!(outcome.state, culprit_model::SourceState::Collected | culprit_model::SourceState::Empty)
    })
}

pub(crate) fn has_index_catalog(scan: &Scan<'_>) -> bool {
    use crate::source_id;
    // The portable projection alone cannot establish that the native sharding catalog is complete.
    let relevant =
        [source_id::TABLES, source_id::INDEXES, source_id::FOREIGN_KEYS, source_id::COLUMNS, source_id::CATALOG];
    let sources = &scan.base().fields().sources;
    !scan.engine().spec().requires_docdb_sharding_for_index_catalog()
        && relevant.iter().all(|source| {
            culprit_model::coverage::source_outcome(sources, source).is_none_or(|outcome| {
                !matches!(outcome.state, culprit_model::SourceState::Partial | culprit_model::SourceState::Unavailable)
            })
        })
        && (source_established(scan, source_id::CATALOG)
            || (source_established(scan, source_id::TABLES) && source_established(scan, source_id::INDEXES)))
}

pub(crate) fn has_index_history(_scan: &Scan<'_>) -> bool {
    // All-read-member scope and per-member reset clocks live in the bound evidence today.
    // The portable declaration cannot prove absence from base counters alone.
    false
}

pub(crate) fn has_foreign_keys(scan: &Scan<'_>) -> bool {
    source_established(scan, crate::source_id::FOREIGN_KEYS) || source_established(scan, crate::source_id::CATALOG)
}

pub(crate) fn has_plan_evidence(scan: &Scan<'_>) -> bool {
    scan.base()
        .fields()
        .workload
        .as_ref()
        .is_some_and(|work| !work.queries.is_empty() && work.queries.iter().all(|query| query.plan.is_some()))
}

pub(crate) fn has_table_writes(scan: &Scan<'_>) -> bool {
    let tables = &scan.base().fields().tables;
    !tables.is_empty() && tables.iter().all(|table| table.inserts.is_some())
}

pub(crate) fn has_table_scans(scan: &Scan<'_>) -> bool {
    let tables = &scan.base().fields().tables;
    !tables.is_empty() && tables.iter().all(|table| table.rows.is_some() && table.seq_rows_read.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{index_health, indexes};
    use culprit_check_kit::Contributions;

    #[test]
    fn index_diagnoses_use_only_their_paired_scan_and_preserve_legacy_findings() {
        let fixture = include_str!("../../../../../../fixtures/mssql-demo.json");
        let snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
        let other: Snapshot = serde_json::from_str(fixture).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let resolved = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(resolved).unwrap();
        let other_pair = other.checked_pair().unwrap();
        let evidence = IndexEvidence::from_inputs(&inputs);
        let contributions = Contributions::default();
        let scan = Scan::open(inputs.base(), resolved.engine(), &contributions).unwrap();
        let another = Scan::open(other_pair.base(), resolved.engine(), &contributions).unwrap();
        let access = EngineAccess::admitted(resolved.engine());
        let plans = CheckEngines::Admitted(&roster).plans();

        let duplicate = indexes::DuplicateIndexDiagnosis::bind(evidence);
        let filtered = indexes::FilteredScanDiagnosis::bind(evidence);
        let unused = indexes::UnusedIndexDiagnosis::bind(evidence);
        let foreign_key = indexes::UnindexedFkDiagnosis::bind(evidence);
        let overlap = index_health::OverlappingIndexDiagnosis::bind(evidence);
        let over_indexed = index_health::OverIndexedDiagnosis::bind(evidence);
        let scans = index_health::ScanHeavyDiagnosis::bind(evidence);
        let checks: [(&dyn kit::Check, &dyn crate::Check); 7] = [
            (&filtered, &indexes::FilteredScanCheck),
            (&unused, &indexes::UnusedIndexCheck),
            (&duplicate, &indexes::DuplicateIndexCheck),
            (&foreign_key, &indexes::UnindexedFkCheck),
            (&overlap, &index_health::OverlappingIndexCheck),
            (&over_indexed, &index_health::OverIndexedCheck),
            (&scans, &index_health::ScanHeavyCheck),
        ];
        for (check, legacy) in checks {
            let findings = check.run(&scan).unwrap();
            let original = legacy.run_in(&snapshot, access, plans);
            assert_eq!(findings.len(), original.len(), "{:?}", check.declaration().id);
            for (finding, original) in findings.into_iter().zip(original) {
                assert_eq!(serde_json::to_value(finding).unwrap(), serde_json::to_value(original).unwrap());
            }
        }
        let duplicate = &duplicate as &dyn kit::Check;
        let findings = duplicate.run(&scan).unwrap();
        assert!(!findings.is_empty(), "the fixture has duplicate index evidence");
        assert_eq!(findings[0].facts.fix_kind, Some(crate::FixActionKind::DropIndex));
        assert_eq!(findings[0].facts.index_advice, Some(crate::IndexAdviceRole::Cleanup));
        assert!(duplicate.run(&another).is_err(), "even equal portable rows cannot borrow another capture's evidence");
    }

    #[test]
    fn advisor_add_membership_does_not_require_executable_sql() {
        let snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../../fixtures/yugabyte-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&snapshot.server.engine).unwrap();
        let findings = crate::Check::run_in(
            &indexes::FilteredScanCheck,
            &snapshot,
            EngineAccess::admitted(engine),
            CheckEngines::Admitted(&roster).plans(),
        );
        let advice = findings
            .iter()
            .find(|f| f.fix.as_ref().is_none_or(|fix| fix.sql.is_none()))
            .expect("the fixture shows a filtered scan without a script");
        assert_eq!(advice.facts.index_advice, Some(crate::IndexAdviceRole::Add));
        assert_eq!(advice.facts.fix_kind, None);
    }
}
