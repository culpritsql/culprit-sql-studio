//! Bound input and assembly for checks with a retained Core entry.

use crate::SnapshotDraft as Snapshot;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Evidence, MetricEvidence, MetricValue, Scan, ScoreBasis, Tense, Words,
};
use culprit_model::{
    CheckId, DatabaseIdentity, EngineId, EngineRefusal, MetricKey, SectionProvenance, UtcInstant, parse_utc_instant,
};

use super::{
    Category, EngineAccess, Finding, Fix, Severity, SubjectKind, Unit, base_score, counter_days,
    counters_may_be_reset_in, days_between, days_counted, subject, t,
};
#[cfg(test)]
use crate::analysis::support::finding;
use crate::analysis::support::score_for_share;

#[cfg(test)]
use culprit_check_kit::Verdict;
#[cfg(test)]
use culprit_model::{Metric, finding::Impact};

pub(crate) static MSSQL: &[EngineId] = &[crate::engine_ids::MSSQL];
pub(crate) static MYSQL: &[EngineId] = &[crate::engine_ids::MYSQL];
pub(crate) static POSTGRES: &[EngineId] = &[crate::engine_ids::POSTGRES];

pub(crate) struct Bound<T> {
    origin: SectionProvenance,
    value: T,
}

impl<T> Bound<T> {
    /// Build only at the retained-snapshot adapter, after the source has been validated.
    pub(crate) fn from_snapshot(source: &Snapshot, value: T) -> culprit_model::Result<Self> {
        Ok(Self {
            origin: SectionProvenance {
                engine: source.server.engine.clone(),
                scan_id: Some(source.id.clone()),
                database: source.identity.clone(),
                taken_at: UtcInstant::parse(source.taken_at.as_str())?,
            },
            value,
        })
    }

    pub(crate) fn read(&self, scan: &Scan<'_>) -> culprit_model::Result<&T> {
        let fields = scan.base().fields();
        verify_origin(&self.origin, &scan.engine().id(), &fields.id, fields.identity.as_ref(), scan.taken_at())?;
        Ok(&self.value)
    }

    pub(crate) fn into_contribution(self) -> culprit_check_kit::Contributed<T> {
        culprit_check_kit::Contributed::new(self.origin, self.value)
    }
}

fn verify_origin(
    origin: &SectionProvenance,
    engine: &EngineId,
    scan_id: &str,
    database: Option<&DatabaseIdentity>,
    taken_at: &UtcInstant,
) -> culprit_model::Result<()> {
    if &origin.engine != engine
        || origin.scan_id.as_deref() != Some(scan_id)
        || origin.database.as_ref() != database
        || parse_utc_instant(origin.taken_at.as_str())? != parse_utc_instant(taken_at.as_str())?
    {
        return Err(EngineRefusal::InvalidSource.into());
    }
    Ok(())
}

pub(crate) fn declared(id: &str, category: Category, engines: &'static [EngineId]) -> CheckDecl {
    let mut declaration = CheckDecl::new(CheckId::parse(id).expect("registered check id"), category);
    declaration.applicability = Applicability::Engines(engines);
    declaration
}

pub(crate) fn decision<T>(case: T, key: impl Into<String>, subject: culprit_model::finding::Subject) -> Decision<T> {
    Decision {
        case,
        subject_key: key.into(),
        subject,
        evidence: Evidence::default(),
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Tense::Current,
    }
}

pub(crate) fn map_case<T, U>(decision: Decision<T>, map: impl FnOnce(T) -> U) -> Decision<U> {
    let Decision { case, subject_key, subject, evidence, facts, rate_basis, tense } = decision;
    Decision { case: map(case), subject_key, subject, evidence, facts, rate_basis, tense }
}

pub(crate) fn numeric(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    metric(key, MetricValue::Number { value, unit })
}

pub(crate) fn text(key: &str, value: impl Into<String>) -> MetricEvidence {
    metric(key, MetricValue::Text(value.into()))
}

fn metric(key: &str, value: MetricValue) -> MetricEvidence {
    MetricEvidence { key: Some(MetricKey::parse(key).expect("registered metric key")), value }
}

pub(crate) fn setting_decision<T>(case: T, key: &str, severity: Severity) -> Decision<T> {
    let mut decision = decision(case, key, subject(SubjectKind::Setting, key));
    decision.evidence.impact.score = ScoreBasis::Explicit(base_score(severity) * 0.8);
    decision
}

pub(crate) fn setting_words(title: String, summary: String, fix: Fix) -> Words {
    Words {
        title,
        summary,
        fix: Some(fix),
        verify: vec![t!("check.config.verify.in_effect")],
        impact_label: t!("common.impact.setting"),
        ..Words::default()
    }
}

/// The counter clock used in configuration advice. Catalog keys retain the owner's choice until wording.
#[derive(Clone, Copy)]
pub(crate) enum CounterClock {
    Owner(culprit_model::i18n::CatalogKey<'static>),
    PerformanceSchema,
    Known { days: f64, reset: bool },
    Unknown,
}

impl CounterClock {
    pub(crate) fn from_snapshot(snapshot: &Snapshot, access: EngineAccess) -> Self {
        use crate::engines::CounterResetBasis;
        let profile = access.profile();
        let days = counter_days(snapshot);
        if let Some(key) = profile.unknown_counter_start_key(profile.server_policy(&snapshot.server))
            && (days.is_none() || key == crate::key!("support.since.userstat"))
        {
            return Self::Owner(key);
        }
        if counters_may_be_reset_in(snapshot, profile) {
            return Self::PerformanceSchema;
        }
        let Some(days) = days else { return Self::Unknown };
        let reset = match profile.counter_reset_basis() {
            CounterResetBasis::AlwaysResetTimestamp => true,
            CounterResetBasis::CompareWithServerStart => {
                let hours = snapshot.pressure.as_ref().and_then(|pressure| pressure.uptime_hours);
                let elapsed = snapshot
                    .server
                    .started_at
                    .as_deref()
                    .and_then(|started| days_between(started, snapshot.taken_at.as_str()));
                hours.zip(elapsed).is_some_and(|(hours, elapsed)| (elapsed * 24.0 - hours).abs() > 0.1)
            }
            CounterResetBasis::ServerRestart => false,
        };
        Self::Known { days, reset }
    }

    pub(crate) fn words(self) -> String {
        match self {
            Self::Owner(key) => culprit_model::i18n::t(key, &[]),
            Self::PerformanceSchema => t!("support.since.performance_schema"),
            Self::Unknown => t!("support.since.unknown"),
            Self::Known { days, reset } => {
                let since = if reset { t!("support.since.reset") } else { t!("support.since.restart") };
                if days >= 2.0 {
                    t!("support.since.days", days = days_counted(days), since = since)
                } else if days * 24.0 < 1.0 {
                    t!("support.since.minutes", n = (days * 24.0 * 60.0).round().max(1.0), since = since)
                } else {
                    t!("support.since.hours", n = (days * 24.0).round(), since = since)
                }
            }
        }
    }
}

/// Assemble an owner decision and its wording into one finding for the native check.
#[cfg(test)]
pub(crate) fn assemble_finding<T>(id: &str, decision: Decision<T>, verdict: Verdict, words: Words) -> Finding {
    assert_eq!(decision.evidence.metrics.len(), words.metric_labels.len(), "one label per metric");
    let mut found = finding(id, &decision.subject_key, verdict.category, decision.subject);
    found.severity = verdict.severity;
    found.confidence = verdict.confidence;
    found.actionability = verdict.actionability;
    found.title = words.title;
    found.summary = words.summary;
    found.fix = words.fix;
    found.verify = words.verify;
    found.caveats = words.caveats;
    let mut evidence = decision.evidence;
    if !words.query_notes.is_empty() {
        assert_eq!(evidence.queries.len(), words.query_notes.len(), "one slot per query note");
        for (query, note) in evidence.queries.iter_mut().zip(words.query_notes) {
            if let Some(note) = note {
                query.note = Some(note);
            }
        }
    }
    if !words.metric_texts.is_empty() {
        assert_eq!(evidence.metrics.len(), words.metric_texts.len(), "one slot per metric text");
        for (metric, text) in evidence.metrics.iter_mut().zip(words.metric_texts) {
            if let Some(text) = text {
                metric.value = MetricValue::Text(text);
            }
        }
    }
    found.verification_basis = evidence.verification_basis;
    found.last_seen = evidence.last_seen.map(|at| at.as_str().to_owned());
    found.inactive = evidence.inactive;
    found.queries = evidence.queries;
    let mut facts = decision.facts;
    // The upper constructor still supplies the registration's metadata.
    facts.refine_role = facts.refine_role.or(found.facts.refine_role);
    facts.explains_elapsed_time = facts.explains_elapsed_time.or(found.facts.explains_elapsed_time);
    found.facts.base = facts;
    found.impact = Impact {
        score: match evidence.impact.score {
            ScoreBasis::Severity => base_score(verdict.severity),
            ScoreBasis::DatabaseTimeShare(share) => score_for_share(share),
            ScoreBasis::Explicit(score) => score,
        },
        db_time_share: evidence.impact.db_time_share,
        time_ms_per_day: evidence.impact.time_ms_per_day,
        label: words.impact_label,
        label_key: words.impact_label_key,
    };
    found.metrics = evidence
        .metrics
        .into_iter()
        .zip(words.metric_labels)
        .map(|(metric, label)| {
            let mut result = match metric.value {
                MetricValue::Number { value, unit } => Metric::new(label, value, unit),
                MetricValue::Text(text) => Metric::text(label, text),
            };
            if let Some(key) = metric.key {
                result = result.keyed(key.as_str());
            }
            result
        })
        .collect();
    found
}

#[cfg(test)]
mod tests {
    use super::{
        Applicability, Bound, Category, CheckDecl, CheckId, CounterClock, DatabaseIdentity, Decision, EngineAccess,
        EngineId, EngineRefusal, Evidence, Finding, Fix, Impact, Metric, MetricEvidence, MetricKey, MetricValue, Scan,
        ScoreBasis, SectionProvenance, Severity, SubjectKind, Tense, Unit, UtcInstant, Verdict, Words, base_score,
        counter_days, counters_may_be_reset_in, days_between, days_counted, decision, metric, parse_utc_instant,
        subject, t, verify_origin,
    };
    use crate::analysis::support::{finding, score_for_share};

    #[test]
    fn native_evidence_matches_the_entire_acquisition() {
        let engine = EngineId::from_static("fixture");
        let foreign = EngineId::from_static("another-fixture");
        let database = DatabaseIdentity::server(engine.clone(), "orders", "orders.example.test", 1234, None);
        let another = DatabaseIdentity::server(engine.clone(), "shop", "orders.example.test", 1234, None);
        let taken_at = UtcInstant::parse("2025-01-10T10:00:00.001Z").unwrap();
        let same_instant = UtcInstant::parse("2025-01-10T11:00:00.001+01:00").unwrap();
        let other_instant = UtcInstant::parse("2025-01-10T10:00:00.002Z").unwrap();
        let origin = SectionProvenance {
            engine: engine.clone(),
            scan_id: Some("one".into()),
            database: Some(database.clone()),
            taken_at,
        };
        assert!(verify_origin(&origin, &engine, "one", Some(&database), &same_instant).is_ok());
        for (engine, scan, database, time) in [
            (&foreign, "one", Some(&database), &same_instant),
            (&engine, "two", Some(&database), &same_instant),
            (&engine, "one", Some(&another), &same_instant),
            (&engine, "one", None, &same_instant),
            (&engine, "one", Some(&database), &other_instant),
        ] {
            let error = verify_origin(&origin, engine, scan, database, time).unwrap_err();
            assert_eq!(error.code, culprit_model::Error::from(EngineRefusal::InvalidSource).code);
        }
    }
}
