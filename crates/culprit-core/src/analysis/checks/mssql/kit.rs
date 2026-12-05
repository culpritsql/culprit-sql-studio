//! The checked native input for this owner's checks and the temporary Core finding projection.

use std::marker::PhantomData;

use crate::{CheckEngines, CheckPlans, EngineAccess, Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::evidence::Requirement;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Evidence, MetricEvidence, MetricValue, Scan, ScoreBasis, Verdict, Words,
};
use culprit_model::t;
use culprit_model::{
    Capability, CheckId, EngineId, EngineRefusal, Metric, MetricKey, Result, Unit,
    finding::{Category, Confidence, FindingFacts, Subject, SubjectKind},
};

const OWNERS: &[EngineId] = &[crate::engine_ids::MSSQL];

pub(super) fn declaration(
    id: &str,
    category: Category,
    capabilities: &'static [Capability],
    requires: &'static [Requirement],
) -> CheckDecl {
    let mut check = CheckDecl::new(CheckId::parse(id).expect("declared check ID"), category);
    check.applicability = Applicability::Engines(OWNERS);
    check.capabilities = capabilities;
    check.requires = requires;
    check
}

/// Native evidence supplied by the Core host for this acquisition. The pointer check ties the witness to its
/// paired portable base even if a separate report claims the same id, database identity and clock.
#[derive(Clone, Copy)]
pub(crate) struct MssqlCheckEvidence<'n>(&'n crate::analysis::portable::ScanInputs<'n>);

impl<'n> MssqlCheckEvidence<'n> {
    pub(crate) fn open(scan: &Scan<'_>, inputs: &'n crate::analysis::portable::ScanInputs<'n>) -> Result<Self> {
        let evidence = Self(inputs);
        evidence.for_scan(scan)?;
        Ok(evidence)
    }

    fn for_scan(self, scan: &Scan<'_>) -> Result<NativeInput<'n>> {
        let expected = scan.base().fields();
        let source = self.0.source();
        let snapshot = source.wire();
        let actual = self.0.base().fields();
        if source.engine().id() != OWNERS[0]
            || !std::ptr::eq(source.engine().spec(), scan.engine().spec())
            || !std::ptr::eq(scan.base(), self.0.base())
            || expected.id != actual.id
            || expected.identity != actual.identity
            || culprit_model::parse_utc_instant(expected.taken_at.as_str())?
                != culprit_model::parse_utc_instant(actual.taken_at.as_str())?
        {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(NativeInput {
            snapshot,
            access: EngineAccess::admitted(source.engine()),
            plans: CheckEngines::Admitted(source.roster()).plans(),
        })
    }

    pub(crate) fn bind<C>(self, _: C) -> NativeCheck<'n, C> {
        NativeCheck { evidence: self, check: PhantomData }
    }
}

pub(super) struct NativeInput<'n> {
    pub snapshot: &'n Snapshot,
    pub access: EngineAccess,
    pub plans: CheckPlans<'n>,
}

pub(crate) struct NativeCheck<'n, C> {
    evidence: MssqlCheckEvidence<'n>,
    check: PhantomData<fn() -> C>,
}

impl<'n, C> NativeCheck<'n, C> {
    pub(super) fn evidence(&self, scan: &Scan<'_>) -> Result<NativeInput<'n>> {
        self.evidence.for_scan(scan)
    }
}

pub(super) fn metric(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("declared metric key")),
        value: MetricValue::Number { value, unit },
    }
}

pub(super) fn text_metric(key: &str, value: impl Into<String>) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("declared metric key")),
        value: MetricValue::Text(value.into()),
    }
}

pub(super) fn with_case<C>(d: Decision<()>, case: C) -> Decision<C> {
    Decision {
        case,
        subject_key: d.subject_key,
        subject: d.subject,
        evidence: d.evidence,
        facts: d.facts,
        rate_basis: d.rate_basis,
        tense: d.tense,
    }
}

pub(super) fn metric_labels(metrics: &[MetricEvidence]) -> Vec<String> {
    metrics
        .iter()
        .map(|metric| {
            let key = metric.key.as_ref().expect("a labeled catalog metric");
            crate::i18n::t(key.as_str(), &[])
        })
        .collect()
}

pub(super) fn decision<C>(case: C, key: impl Into<String>, kind: SubjectKind, name: impl Into<String>) -> Decision<C> {
    Decision {
        case,
        subject_key: key.into(),
        subject: Subject { kind, name: name.into() },
        evidence: Evidence::default(),
        facts: FindingFacts::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
    }
}

pub(super) fn verdict(category: Category, severity: culprit_model::Severity, confidence: Confidence) -> Verdict {
    Verdict { severity, confidence, actionability: Default::default(), category }
}

/// The legacy Core registry still expects its concrete finding, including the native attachment slot.
pub(super) fn legacy<C>(declaration: &CheckDecl, decision: Decision<C>, verdict: Verdict, words: Words) -> Finding {
    let mut out = crate::analysis::support::finding(
        declaration.id.as_str(),
        &decision.subject_key,
        verdict.category,
        decision.subject,
    );
    let evidence = decision.evidence;
    out.severity = verdict.severity;
    out.confidence = verdict.confidence;
    out.actionability = verdict.actionability;
    out.facts.base = decision.facts;
    if let Some(role) = declaration.refine_role {
        out.facts.refine_role = Some(role);
    }
    if let Some(slot) = declaration.dashboard_slot {
        out.facts.signal_slot = Some(slot);
    }
    if let Some(explanation) = declaration.explains_elapsed_time {
        out.facts.explains_elapsed_time = Some(explanation);
    }
    out.impact.score = match evidence.impact.score {
        ScoreBasis::Severity => crate::analysis::support::base_score(verdict.severity),
        ScoreBasis::DatabaseTimeShare(share) => share.clamp(0.0, 1.0).sqrt() * 100.0,
        ScoreBasis::Explicit(score) => score,
    };
    out.impact.label = words.impact_label;
    out.impact.label_key = words.impact_label_key;
    out.impact.db_time_share = evidence.impact.db_time_share;
    out.impact.time_ms_per_day = evidence.impact.time_ms_per_day;
    out.title = words.title;
    out.summary = words.summary;
    out.fix = words.fix;
    out.verify = words.verify;
    out.caveats = words.caveats;
    let mut metrics = evidence.metrics;
    if !words.metric_texts.is_empty() {
        assert_eq!(metrics.len(), words.metric_texts.len(), "one text override per metric");
        for (metric, text) in metrics.iter_mut().zip(words.metric_texts) {
            if let Some(text) = text {
                assert!(matches!(metric.value, MetricValue::Text(_)), "text override needs a text metric");
                metric.value = MetricValue::Text(text);
            }
        }
    }
    assert_eq!(metrics.len(), words.metric_labels.len(), "one label per metric");
    out.metrics = metrics
        .into_iter()
        .zip(words.metric_labels)
        .map(|(metric, label)| {
            let metric_value = match metric.value {
                MetricValue::Number { value, unit } => Metric::new(label, value, unit),
                MetricValue::Text(value) => Metric::text(label, value),
            };
            match metric.key {
                Some(key) => metric_value.keyed(key.as_str()),
                None => metric_value,
            }
        })
        .collect();
    out.queries = evidence.queries;
    if !words.query_notes.is_empty() {
        assert_eq!(out.queries.len(), words.query_notes.len(), "one note per referenced query");
        for (reference, note) in out.queries.iter_mut().zip(words.query_notes) {
            reference.note = note;
        }
    }
    out.verification_basis = evidence.verification_basis;
    out.last_seen = evidence.last_seen.map(|time| time.to_string());
    out.inactive = evidence.inactive;
    out
}

// Keep only the measured counter span and the admitted label for wording.
pub(super) fn uptime(engine: &str, hours: Option<f64>, opening: bool) -> String {
    match (hours, opening) {
        (Some(h), opening) if h >= 47.0 => {
            let n = (h / 24.0).round();
            if opening {
                t!("common.since_started.days_opening", engine = engine, n = n, days = format!("{n}"))
            } else {
                t!("common.since_started.days", engine = engine, n = n, days = format!("{n}"))
            }
        }
        (Some(h), opening) if h >= 1.5 => {
            let n = h.round();
            if opening {
                t!("common.since_started.hours_opening", engine = engine, n = n, hours = format!("{n}"))
            } else {
                t!("common.since_started.hours", engine = engine, n = n, hours = format!("{n}"))
            }
        }
        (Some(h), opening) => {
            let n = (h * 60.0).round().max(1.0);
            if opening {
                t!("common.since_started.minutes_opening", engine = engine, n = n, minutes = format!("{n}"))
            } else {
                t!("common.since_started.minutes", engine = engine, n = n, minutes = format!("{n}"))
            }
        }
        (None, false) => t!("common.since_started.unknown", engine = engine),
        (None, true) => t!("common.since_started.unknown_opening", engine = engine),
    }
}
pub(super) use crate::analysis::checks::indexes::wording::CounterPeriod;

macro_rules! native_diagnosis {
    (
        $check:ty, case<$native:lifetime> = $case:ty, declaration = $declaration:ident,
        decide = $decide:expr, verdict = $verdict:path, word = $word:path $(,)?
    ) => {
        impl<$native> culprit_check_kit::Diagnosis for super::kit::NativeCheck<$native, $check> {
            type Case<'s> = $case;

            fn declaration(&self) -> &culprit_check_kit::CheckDecl {
                &$declaration
            }

            fn decide<'s>(
                &self,
                scan: &culprit_check_kit::Scan<'s>,
            ) -> culprit_model::Result<Vec<culprit_check_kit::Decision<Self::Case<'s>>>> {
                let decide: fn(super::kit::NativeInput<$native>) -> Vec<culprit_check_kit::Decision<$case>> = $decide;
                Ok(decide(self.evidence(scan)?))
            }

            fn verdict(&self, case: &Self::Case<'_>) -> culprit_check_kit::Verdict {
                $verdict(case)
            }

            fn word(&self, _: &culprit_check_kit::Wording<'_>, case: &Self::Case<'_>) -> culprit_check_kit::Words {
                $word(case)
            }
        }

        culprit_check_kit::diagnose!(super::kit::NativeCheck<'_, $check>);
    };
}
pub(super) use native_diagnosis;

#[cfg(test)]
mod tests {
    use culprit_check_kit::Contributions;

    use super::*;
    use crate::analysis::checks::mssql::heap_table::HeapTableCheck;

    #[test]
    fn native_evidence_does_not_cross_between_copies_of_a_scan() {
        let wire: Snapshot = serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
        let other = wire.clone();
        let roster = culprit_portable_roster::builtin_subset(OWNERS).unwrap();
        let snapshot = crate::ResolvedSnapshot::resolve(&wire, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(snapshot).unwrap();
        let other_pair = other.checked_pair().unwrap();
        let contributions = Contributions::default();
        let scan = Scan::open(inputs.base(), snapshot.engine(), &contributions).unwrap();
        let other_scan = Scan::open(other_pair.base(), snapshot.engine(), &contributions).unwrap();

        let check = MssqlCheckEvidence::open(&scan, &inputs).unwrap().bind(HeapTableCheck);
        assert!(check.evidence(&scan).is_ok());
        assert!(MssqlCheckEvidence::open(&other_scan, &inputs).is_err());
        assert!(check.evidence(&other_scan).is_err());
    }
}
