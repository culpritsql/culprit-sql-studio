//! Interpret cumulative operational failures using their measured scope and comparable periods.

use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence as CheckEvidence, MetricEvidence, MetricValue,
    Scan, SharedCheck, Verdict, Wording, Words,
    evidence::requirements::{Observation, Requirement},
    incident_limit::NEW_ERRORS,
};
use culprit_model::finding::{Actionability, Category, Confidence, DashboardSignalSlot, Subject, SubjectKind};
use culprit_model::resources::{FileScope, OperationalCounter, OperationalCounterKind as Kind};
use culprit_model::{Fix, MetricKey, Result, Severity, Unit, format, key, t};

const TOTAL: &str = key!("check.operational_errors.metric.total");
const NEW: &str = key!("check.operational_errors.metric.new");
const LATEST: &str = key!("check.operational_errors.metric.latest");

fn metric(key: &str, value: MetricValue) -> MetricEvidence {
    MetricEvidence { key: Some(MetricKey::parse(key).expect("declared check metric")), value }
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::OperationalErrors,
        Category::Maintenance,
        culprit_check_kit::who::FAILED_STATEMENT,
        &[Requirement::Observed(Observation::OperationalCounters, &[])],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.operational_errors.info.title"),
            description: culprit_model::t!("check.operational_errors.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.dashboard_slot = Some(DashboardSignalSlot::OperationalHealth);
    declaration
});

pub struct OperationalErrorsDiagnosis {
    counters: Contributed<Vec<OperationalCounter>>,
}

impl OperationalErrorsDiagnosis {
    pub fn bind(counters: Contributed<Vec<OperationalCounter>>) -> Self {
        Self { counters }
    }
}

impl Diagnosis for OperationalErrorsDiagnosis {
    type Case<'s> = ErrorCounter;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let minutes = fields.scan_request.as_ref().map_or(24 * 60, |request| request.window_minutes.max(1));
        Ok(select_counters(scan.contribution(&self.counters)?.iter(), fields.taken_at.as_str(), minutes)
            .into_iter()
            .map(decision)
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(OperationalErrorsDiagnosis);

/// A counter of failures or waits that recorded any, and what it establishes.
pub struct ErrorCounter {
    counter: OperationalCounter,
    /// The earlier reading inside the requested period it compares with, and the events counted since.
    recent: Option<(String, f64)>,
    taken_at: String,
    /// Counted for the whole server: context, never graded on this database.
    shared: bool,
    /// Pages of this database that failed their checksum or a read.
    corruption: bool,
    /// New events between scans, or corruption: something to attend to now.
    current: bool,
}

fn select_counters<'a>(
    counters: impl Iterator<Item = &'a OperationalCounter>,
    taken_at: &str,
    minutes: u32,
) -> Vec<ErrorCounter> {
    let now = format::epoch_seconds(taken_at);
    let window_secs = f64::from(minutes) * 60.0;
    let start = now.map(|n| n - window_secs * 1.25);
    counters
        .filter_map(|c| {
            if !c.count.is_finite() || c.count <= 0.0 {
                return None;
            }
            let recent = c.before.as_ref().filter(|b| {
                format::epoch_seconds(&b.at).zip(start).is_some_and(|(a, start)| a >= start)
                    && format::epoch_seconds(&b.at).zip(now).is_some_and(|(a, n)| a < n)
                    && c.count >= b.count
                    && (c.count > b.count
                        || format::epoch_seconds(&b.at).zip(now).is_some_and(|(a, n)| n - a >= window_secs * 0.8))
            });
            let delta = recent.map(|b| c.count - b.count);
            let shared = c.scope == FileScope::Server;
            let corruption = c.kind == Kind::ChecksumFailures && !shared;
            let current = corruption || (delta.is_some_and(|new| new >= NEW_ERRORS as f64) && !shared);
            if delta == Some(0.0) && !corruption {
                return None;
            }
            Some(ErrorCounter {
                counter: c.clone(),
                recent: recent.map(|before| (before.at.clone(), c.count - before.count)),
                taken_at: taken_at.to_owned(),
                shared,
                corruption,
                current,
            })
        })
        .collect()
}

fn verdict(case: &ErrorCounter) -> Verdict {
    let severity = if case.corruption {
        Severity::High
    } else if case.current {
        Severity::Medium
    } else {
        Severity::Low
    };
    Verdict {
        severity,
        confidence: Confidence::High,
        category: Category::Maintenance,
        actionability: if case.current { Actionability::NeedsAttention } else { Actionability::Information },
    }
}

fn metrics(case: &ErrorCounter) -> Vec<culprit_check_kit::MetricEvidence> {
    let mut metrics = vec![metric(TOTAL, MetricValue::Number { value: case.counter.count, unit: Unit::Count })];
    if let Some((_, delta)) = &case.recent {
        metrics.push(metric(NEW, MetricValue::Number { value: *delta, unit: Unit::Count }));
    }
    if let Some(at) = &case.counter.last_event_at {
        metrics.push(metric(LATEST, MetricValue::Text(at.clone())));
    }
    metrics
}

fn subject_key(kind: Kind) -> &'static str {
    match kind {
        Kind::ArchiveFailures => "archive",
        Kind::SubscriptionApplyErrors => "subscription-apply",
        Kind::SubscriptionSyncErrors => "subscription-sync",
        Kind::StandbyConflicts => "standby-conflicts",
        Kind::RedoLogWaits => "redo-waits",
        Kind::ChecksumFailures => "checksum-failures",
        Kind::ConnectionFailures => "connection-failures",
    }
}

fn decision(case: ErrorCounter) -> Decision<ErrorCounter> {
    Decision {
        subject_key: format!("{}:{}", subject_key(case.counter.kind), case.counter.subject),
        subject: Subject { kind: SubjectKind::Database, name: case.counter.subject.clone() },
        evidence: CheckEvidence { metrics: metrics(&case), ..Default::default() },
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: if case.current { culprit_check_kit::Tense::Current } else { culprit_check_kit::Tense::Historical },
        case,
    }
}

fn words(e: &ErrorCounter) -> Words {
    let c = &e.counter;
    let (label, why, fix) = match c.kind {
        Kind::ArchiveFailures => (
            t!("check.operational_errors.label.archive"),
            t!("check.operational_errors.why.archive", subject = &c.subject),
            t!("check.operational_errors.fix.archive"),
        ),
        Kind::SubscriptionApplyErrors => (
            t!("check.operational_errors.label.subscription_apply"),
            t!("check.operational_errors.why.subscription_apply", subject = &c.subject),
            t!("check.operational_errors.fix.subscription_apply"),
        ),
        Kind::SubscriptionSyncErrors => (
            t!("check.operational_errors.label.subscription_sync"),
            t!("check.operational_errors.why.subscription_sync", subject = &c.subject),
            t!("check.operational_errors.fix.subscription_sync"),
        ),
        Kind::StandbyConflicts => (
            t!("check.operational_errors.label.standby_conflicts"),
            t!("check.operational_errors.why.standby_conflicts", subject = &c.subject),
            t!("check.operational_errors.fix.standby_conflicts"),
        ),
        Kind::RedoLogWaits => (
            t!("check.operational_errors.label.redo_waits"),
            t!("check.operational_errors.why.redo_waits", subject = &c.subject),
            t!("check.operational_errors.fix.redo_waits"),
        ),
        Kind::ChecksumFailures => (
            t!("check.operational_errors.label.checksum_failures"),
            t!("check.operational_errors.why.checksum_failures", subject = &c.subject),
            t!("check.operational_errors.fix.checksum_failures"),
        ),
        Kind::ConnectionFailures => (
            t!("check.operational_errors.label.connection_failures"),
            t!("check.operational_errors.why.connection_failures", subject = &c.subject),
            t!("check.operational_errors.fix.connection_failures"),
        ),
    };
    let delta = e.recent.as_ref().map(|(_, delta)| *delta);
    let mut words = Words {
        title: match delta {
            Some(delta) => t!("check.operational_errors.title.new", label = &label, count = format::count(delta)),
            None => t!("check.operational_errors.title.history", label = &label, count = format::count(c.count)),
        },
        ..Words::default()
    };
    let mut summary = vec![why];
    summary.push(match c.since.as_deref() {
        Some(since) => t!("check.operational_errors.summary.since", since = format::moment(since)),
        None => t!("check.operational_errors.summary.period_unknown"),
    });
    if let Some((from, _)) = &e.recent {
        summary.push(t!(
            "check.operational_errors.summary.compared",
            from = format::moment(from),
            to = format::moment(&e.taken_at)
        ));
    }
    summary.push(if e.shared {
        t!("check.operational_errors.summary.shared")
    } else if e.corruption {
        t!("check.operational_errors.summary.corruption")
    } else if e.recent.is_none() {
        t!("check.operational_errors.summary.history")
    } else {
        t!("check.operational_errors.summary.new")
    });
    words.summary = summary.join(" ");
    words.impact_label = if let Some(d) = delta {
        t!("check.operational_errors.impact.new", count = format::count(d))
    } else if e.corruption {
        t!("check.operational_errors.impact.corrupt_pages", count = format::count(c.count))
    } else {
        t!("check.operational_errors.impact.history")
    };
    words.metric_labels = metrics(e)
        .iter()
        .filter_map(|metric| metric.key.as_ref())
        .map(|key| culprit_model::i18n::t(key.as_str(), &[]))
        .collect();
    words.fix = Some(Fix { summary: fix, sql: None, cost: None });
    words.verify = vec![t!("check.operational_errors.verify")];
    words
}

#[cfg(test)]
mod tests;
