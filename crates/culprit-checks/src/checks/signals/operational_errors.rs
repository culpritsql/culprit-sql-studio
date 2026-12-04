use super::*;
use crate::checks::pressure::kit::{self, ScanEvidence};
use crate::evidence::{Observation, Requirement as Evidence};
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, Scan, Verdict, Wording, Words,
    evidence::Requirement,
};
use culprit_core::FileScope;
use culprit_core::operations::{OperationalCounter, OperationalCounterKind as Kind};
use culprit_model::finding::Actionability;
use culprit_model::t;
use culprit_model::{CheckId, Result, finding::DashboardSignalSlot};
use std::sync::LazyLock;

const ID: &str = "operational-errors";
const TOTAL: &str = key!("check.operational_errors.metric.total");
const NEW: &str = key!("check.operational_errors.metric.new");
const LATEST: &str = key!("check.operational_errors.metric.latest");

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Maintenance);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().operational_signals);
    declaration.dashboard_slot = Some(DashboardSignalSlot::OperationalHealth);
    // Receipt coverage remains an upper evidence gate until it is in the portable scan.
    declaration.requires = &[Requirement::Observed(|_| false)];
    declaration
});

pub(crate) struct OperationalErrorsDiagnosis<'a> {
    pub counters: &'a ScanEvidence<Vec<OperationalCounter>>,
}

impl Diagnosis for OperationalErrorsDiagnosis<'_> {
    type Case<'s> = ErrorCounter;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let minutes = fields.scan_request.as_ref().map_or(24 * 60, |request| request.window_minutes);
        Ok(select_counters(self.counters.open(scan)?.iter(), fields.taken_at.as_str(), minutes)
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

culprit_check_kit::diagnose!(OperationalErrorsDiagnosis<'_>);

pub fn operational_errors_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.operational_errors.info.title"),
        category: Category::Maintenance,
        engines: engines.where_supported(|s| s.operational_signals),
        requires: vec![],
        description: t!("check.operational_errors.info.description"),
    }
}

check!(
    OperationalErrorsCheck: operational_errors_info, select = roster,
    decide = error_counters,
    render = operational_errors_finding,
    case<'s> = ErrorCounter,
    evidence = &[Evidence::Observed(
        Observation::OperationalCounters,
        &[
            culprit_core::source_id::ARCHIVER,
            culprit_core::source_id::SUBSCRIPTION_ERRORS,
            culprit_core::source_id::STANDBY_CONFLICTS,
            culprit_core::source_id::REDO_PRESSURE,
        ],
    )],
);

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

fn error_counters(snapshot: &Snapshot) -> Vec<ErrorCounter> {
    let minutes = snapshot.options.as_ref().map_or(24 * 60, |options| options.window_in_minutes());
    select_counters(snapshot.counters(), &snapshot.taken_at, minutes)
}

fn select_counters<'a>(
    counters: impl Iterator<Item = &'a OperationalCounter>,
    taken_at: &str,
    minutes: u32,
) -> Vec<ErrorCounter> {
    let now = parse_epoch_seconds(taken_at);
    let window_secs = f64::from(minutes) * 60.0;
    let start = now.map(|n| n - window_secs * 1.25);
    counters
        .filter_map(|c| {
            if !c.count.is_finite() || c.count <= 0.0 {
                return None;
            }
            let recent = c.before.as_ref().filter(|b| {
                parse_epoch_seconds(&b.at).zip(start).is_some_and(|(a, start)| a >= start)
                    && parse_epoch_seconds(&b.at).zip(now).is_some_and(|(a, n)| a < n)
                    && c.count >= b.count
                    && (c.count > b.count
                        || parse_epoch_seconds(&b.at).zip(now).is_some_and(|(a, n)| n - a >= window_secs * 0.8))
            });
            let delta = recent.map(|b| c.count - b.count);
            let shared = c.scope == FileScope::Server;
            let corruption = c.kind == Kind::ChecksumFailures && !shared;
            let current = corruption || (delta.is_some_and(|d| d >= 10.0) && !shared);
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
    let mut metrics = vec![kit::number(TOTAL, case.counter.count, Unit::Count)];
    if let Some((_, delta)) = &case.recent {
        metrics.push(kit::number(NEW, *delta, Unit::Count));
    }
    if let Some(at) = &case.counter.last_event_at {
        metrics.push(kit::text(LATEST, at.clone()));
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
        subject: subject(SubjectKind::Database, &case.counter.subject),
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
    let mut words = Words::default();
    words.title = match delta {
        Some(delta) => t!("check.operational_errors.title.new", label = &label, count = format::count(delta)),
        None => t!("check.operational_errors.title.history", label = &label, count = format::count(c.count)),
    };
    let mut summary = vec![why];
    summary.push(match c.since.as_deref() {
        Some(since) => t!("check.operational_errors.summary.since", since = since),
        None => t!("check.operational_errors.summary.period_unknown"),
    });
    if let Some((from, _)) = &e.recent {
        summary.push(t!("check.operational_errors.summary.compared", from = from, to = &e.taken_at));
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
        .map(|key| culprit_core::i18n::t(key.as_str(), &[]))
        .collect();
    words.fix = Some(Fix { summary: fix, sql: None, cost: None });
    words.verify = vec![t!("check.operational_errors.verify")];
    words
}

fn operational_errors_finding(_: &Snapshot, case: ErrorCounter) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case);
    kit::legacy(&DECLARATION, decision(case), verdict, words)
}
