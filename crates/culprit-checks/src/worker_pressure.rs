//! Evaluate connection limits and owner-qualified worker-queue observations.

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, GradedSignal, MetricEvidence, MetricValue,
    Scan, Verdict, Wording, Words,
    evidence::Requirement,
    worker_queue::{WorkerQueue, uptime_words},
};
use culprit_model::finding::{Actionability, Category, Confidence, Subject, SubjectKind};
use culprit_model::resources::{Pressure as PortablePressure, signal_id};
use culprit_model::{CheckId, Engine, Fix, MetricKey, Result, ServerInfo, Severity, Unit, format, key, t};
use std::sync::LazyLock;

const CONNECTIONS_METRIC: &str = key!("check.worker_pressure.metric.connections");
const WAITED_METRIC: &str = key!("check.worker_pressure.metric.waited");
const WAITING_METRIC: &str = key!("check.worker_pressure.metric.waiting");
const NEAR_CONNECTION_LIMIT: f64 = 85.0;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration =
        CheckDecl::new(CheckId::parse("worker-pressure").expect("declared check ID"), Category::Configuration, || {
            culprit_check_kit::CheckText {
                title: culprit_model::t!("check.worker_pressure.info.title"),
                description: culprit_model::t!("check.worker_pressure.info.description"),
            }
        });
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().operational_signals);
    declaration.requires = &[Requirement::Observed(|scan| {
        scan.base()
            .fields()
            .pressure
            .as_ref()
            .and_then(|pressure| pressure.signal(&MetricKey::from_static(signal_id::CONNECTIONS)))
            .is_some()
    })];
    declaration.graded_signal =
        Some(GradedSignal { key: MetricKey::parse(signal_id::THREADPOOL_WAITING).expect("a valid signal key") });
    declaration
});

pub struct WordsPolicy {
    pub idle: fn() -> String,
    pub fix: fn() -> String,
    pub queue: fn(WorkerQueue, Option<f64>, &str) -> Words,
}

pub struct WorkerPressureDiagnosis {
    queue: Option<Contributed<WorkerQueue>>,
    policy: WordsPolicy,
}

impl WorkerPressureDiagnosis {
    pub fn bind(queue: Option<Contributed<WorkerQueue>>, policy: WordsPolicy) -> Self {
        Self { queue, policy }
    }
}

impl Diagnosis for WorkerPressureDiagnosis {
    type Case<'s> = WorkerCase;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let pressure = scan.base().fields().pressure.as_ref();
        let engine = scan.engine();
        let case = match &self.queue {
            Some(queue) => Some(WorkerPressure::Threadpool(*scan.contribution(queue)?)),
            None => connection_case(engine, pressure),
        };
        let uptime_hours = pressure.and_then(|pressure| pressure.uptime_hours);
        Ok(case.into_iter().map(|case| decision(WorkerCase { case, uptime_hours, engine })).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, wording.server(), &self.policy)
    }
}

culprit_check_kit::diagnose!(WorkerPressureDiagnosis);

fn number(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("valid metric key")),
        value: MetricValue::Number { value, unit },
    }
}

/// Running out of the server's workers (SQL Server) or connections (PostgreSQL, MySQL).
#[derive(Clone, Copy)]
pub enum WorkerPressure {
    Threadpool(WorkerQueue),
    /// The whole server's connections near max_connections now, or at it once since the start.
    Connections {
        /// Connections in use, in percent of max_connections.
        used: f64,
        peak: Option<Peak>,
        /// Seconds since the busiest moment, when the server keeps it.
        peak_ago: Option<f64>,
    },
}

/// The busiest moment since the start, said when connections aren't near the limit now.
#[derive(Clone, Copy)]
pub enum Peak {
    /// Above today's max_connections, in percent of it: the limit was lowered since.
    AboveLimit(f64),
    /// At the limit.
    AtLimit,
}

pub struct WorkerCase {
    case: WorkerPressure,
    uptime_hours: Option<f64>,
    engine: Engine,
}

fn connection_case(engine: Engine, pressure: Option<&PortablePressure>) -> Option<WorkerPressure> {
    let signal = |key| pressure?.signal(&MetricKey::from_static(key)).map(|signal| signal.value);
    engine.spec().connection_slot_uses_processes()?;
    let used = signal(signal_id::CONNECTIONS)?;
    let peak = signal(signal_id::MAX_USED_CONNECTIONS);
    let hit_limit = peak.is_some_and(|value| value >= 100.0);
    if used < NEAR_CONNECTION_LIMIT && !hit_limit {
        return None;
    }
    Some(WorkerPressure::Connections {
        used,
        peak: peak
            .filter(|_| used < NEAR_CONNECTION_LIMIT)
            .map(|value| if value > 100.0 { Peak::AboveLimit(value) } else { Peak::AtLimit }),
        peak_ago: signal(signal_id::MAX_USED_CONNECTIONS_AGO),
    })
}

fn verdict(input: &WorkerCase) -> Verdict {
    let (severity, confidence) = match input.case {
        WorkerPressure::Threadpool(WorkerQueue { severity, confidence, .. }) => (severity, confidence),
        WorkerPressure::Connections { .. } => (Severity::Low, Confidence::High),
    };
    Verdict {
        severity,
        confidence,
        category: Category::Configuration,
        actionability: Actionability::OptionalImprovement,
    }
}

fn metrics(case: &WorkerPressure) -> impl Iterator<Item = (&'static str, f64, Unit)> {
    let slots = match *case {
        WorkerPressure::Threadpool(WorkerQueue { waiting, total, .. }) => [
            total.filter(|total| *total > 0.0).map(|total| (WAITED_METRIC, total, Unit::Ms)),
            (waiting > 0.0).then_some((WAITING_METRIC, waiting, Unit::Count)),
        ],
        WorkerPressure::Connections { used, .. } => [Some((CONNECTIONS_METRIC, used / 100.0, Unit::Ratio)), None],
    };
    slots.into_iter().flatten()
}

fn decision(case: WorkerCase) -> Decision<WorkerCase> {
    let subject = match case.case {
        WorkerPressure::Threadpool(_) => Subject { kind: SubjectKind::Database, name: "server".into() },
        WorkerPressure::Connections { .. } => Subject { kind: SubjectKind::Setting, name: "max_connections".into() },
    };
    Decision {
        subject_key: "server".to_owned(),
        subject,
        evidence: Evidence {
            metrics: metrics(&case.case).map(|(key, value, unit)| number(key, value, unit)).collect(),
            ..Default::default()
        },
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

fn words(input: &WorkerCase, server: &ServerInfo, policy: &WordsPolicy) -> Words {
    let profile = input.engine.spec();
    let engine = profile.product(&server.product).map_or_else(|| profile.label(), |product| product.label);
    let labels = metrics(&input.case).map(|(key, _, _)| culprit_model::i18n::t(key, &[])).collect();
    if let WorkerPressure::Threadpool(queue) = input.case {
        let mut words = (policy.queue)(queue, input.uptime_hours, engine);
        words.metric_labels = labels;
        return words;
    }
    let mut words = Words { metric_labels: labels, ..Default::default() };
    if let WorkerPressure::Connections { used, peak, peak_ago } = input.case {
        let percent = format!("{used:.0}");
        words.title = match peak_ago {
            _ if used >= NEAR_CONNECTION_LIMIT => t!("check.worker_pressure.title.connections", percent = &percent),
            Some(s) => {
                t!("check.worker_pressure.title.limit_ago", engine = engine, ago = format::duration(s * 1000.0))
            }
            None => t!(
                "check.worker_pressure.title.limit_since",
                engine = engine,
                since = uptime_words(input.uptime_hours, engine, false)
            ),
        };
        let mut summary = vec![t!("check.worker_pressure.summary.connections")];
        match peak {
            Some(Peak::AboveLimit(p)) => {
                summary.push(t!("check.worker_pressure.summary.lowered", percent = format!("{p:.0}")))
            }
            Some(Peak::AtLimit) => {
                summary.push(t!("check.worker_pressure.summary.busiest", engine = engine, percent = &percent))
            }
            None => {}
        }
        summary.push((policy.idle)());
        summary.push(t!("check.worker_pressure.summary.fewer"));
        words.summary = summary.join(" ");
        words.impact_label = t!("check.worker_pressure.impact.connections", percent = &percent);
        words.fix = Some(Fix { summary: (policy.fix)(), sql: None, cost: None });
        words.verify = vec![t!("check.worker_pressure.verify.connections")];
    }
    words
}
