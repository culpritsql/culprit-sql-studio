//! SQL Server diagnoses for compilation pressure, synchronous refresh and measured resource limits.

use culprit_check_kit::{Applicability, CheckDecl, Decision, Evidence, MetricEvidence, MetricValue, Verdict};
use culprit_model::finding::{Category, Confidence, Subject, SubjectKind};
use culprit_model::{EngineId, MetricKey, Severity, Unit, format, t};

pub mod compile_pressure;
pub mod sync_stats_refresh;
pub mod tier_limit;
pub mod utilization;

static OWNERS: &[EngineId] = &[culprit_mssql_portable::ID];

pub(super) fn declaration(
    check: crate::MssqlCheck,
    category: Category,
    requires: &'static [culprit_check_kit::evidence::requirements::Requirement<'static>],
    text: fn() -> culprit_check_kit::CheckText,
) -> CheckDecl {
    let mut declaration = CheckDecl::new(check, category, requires, text);
    declaration.applicability = Applicability::Engines(OWNERS);
    declaration
}

pub(super) fn decision<T>(case: T, key: &str, kind: SubjectKind, subject: &str) -> Decision<T> {
    Decision {
        case,
        subject_key: key.to_owned(),
        subject: Subject { kind, name: subject.to_owned() },
        evidence: Evidence::default(),
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
    }
}

pub(super) fn verdict(category: Category, severity: Severity, confidence: Confidence) -> Verdict {
    Verdict { category, severity, confidence, actionability: Default::default() }
}

pub(super) fn metric(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("declared check metric")),
        value: MetricValue::Number { value, unit },
    }
}

pub(super) fn metric_labels(metrics: &[MetricEvidence]) -> Vec<String> {
    metrics
        .iter()
        .map(|metric| {
            let key = metric.key.as_ref().expect("a labeled catalog metric");
            culprit_model::i18n::t(key.as_str(), &[])
        })
        .collect()
}

// Keep only the measured counter span and the admitted label for wording.
pub fn uptime(engine: &str, hours: Option<f64>, opening: bool) -> String {
    match (hours, opening) {
        (Some(h), opening) if h >= 47.0 => {
            let n = (h / 24.0).round();
            if opening {
                t!("common.since_started.days_opening", engine = engine, n = n, days = format::digits(format!("{n}")))
            } else {
                t!("common.since_started.days", engine = engine, n = n, days = format::digits(format!("{n}")))
            }
        }
        (Some(h), opening) if h >= 1.5 => {
            let n = h.round();
            if opening {
                t!("common.since_started.hours_opening", engine = engine, n = n, hours = format::digits(format!("{n}")))
            } else {
                t!("common.since_started.hours", engine = engine, n = n, hours = format::digits(format!("{n}")))
            }
        }
        (Some(h), opening) => {
            let n = (h * 60.0).round().max(1.0);
            if opening {
                t!(
                    "common.since_started.minutes_opening",
                    engine = engine,
                    n = n,
                    minutes = format::digits(format!("{n}"))
                )
            } else {
                t!("common.since_started.minutes", engine = engine, n = n, minutes = format::digits(format!("{n}")))
            }
        }
        (None, false) => t!("common.since_started.unknown", engine = engine),
        (None, true) => t!("common.since_started.unknown_opening", engine = engine),
    }
}

pub mod page_latch;

pub mod log_reuse;

pub mod compilation_queue;
pub mod compilations;

pub mod allocation;
pub mod storage_capacity;

pub mod compilation_policy;
