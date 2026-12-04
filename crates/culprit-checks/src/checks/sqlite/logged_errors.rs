//! The `logged-errors` check: SQL errors an application's structured query log recorded, by their code.

use crate::checks::config::kit;
use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use std::sync::LazyLock;

use crate::checks::queries::*;
use crate::evidence::{Observation, Requirement as Evidence};
use culprit_core::operations::LoggedFailure;
use culprit_model::finding::Actionability;
use culprit_model::t;

pub fn logged_errors_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.logged_errors.info.title"),
        category: Category::Queries,
        engines: vec![culprit_core::engine_ids::SQLITE],
        requires: vec![Capability::QueryLog],
        description: t!("check.logged_errors.info.description"),
    }
}

check!(
    LoggedErrorsCheck: logged_errors_info,
    decide = logged_errors,
    render = logged_error_finding,
    case<'s> = LoggedError<'s>,
    evidence = &[Evidence::Observed(Observation::LogFailures, &[])],
);

/// An error code the application's log recorded for a statement, and what it establishes.
pub struct LoggedError<'s> {
    failure: &'s LoggedFailure,
    /// What the code means, which says what to do about it.
    code: ErrorCode,
    /// A storage, integrity or allocation failure dated within the scan's window: it needs attention.
    critical: bool,
}

/// The codes Culprit knows the meaning of.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ErrorCode {
    Busy,
    Locked,
    BusySnapshot,
    Constraint,
    Full,
    ReadOnly,
    /// SQLITE_IOERR and SQLITE_CORRUPT.
    Storage,
    /// A required allocation failed, without identifying the consumer responsible for the pressure.
    Allocation,
    Unrecognized,
}

impl ErrorCode {
    fn of(code: &str) -> Self {
        match code {
            "SQLITE_BUSY" => ErrorCode::Busy,
            "SQLITE_LOCKED" => ErrorCode::Locked,
            "SQLITE_BUSY_SNAPSHOT" => ErrorCode::BusySnapshot,
            "SQLITE_CONSTRAINT" => ErrorCode::Constraint,
            "SQLITE_FULL" => ErrorCode::Full,
            "SQLITE_READONLY" => ErrorCode::ReadOnly,
            "SQLITE_IOERR" | "SQLITE_CORRUPT" => ErrorCode::Storage,
            "SQLITE_NOMEM" | "SQLITE_IOERR_NOMEM" => ErrorCode::Allocation,
            _ => ErrorCode::Unrecognized,
        }
    }

    /// What the code says happened.
    fn why(self) -> String {
        match self {
            ErrorCode::Busy => t!("check.logged_errors.why.busy"),
            ErrorCode::Locked => t!("check.logged_errors.why.locked"),
            ErrorCode::BusySnapshot => t!("check.logged_errors.why.busy_snapshot"),
            ErrorCode::Constraint => t!("check.logged_errors.why.constraint"),
            ErrorCode::Full => t!("check.logged_errors.why.full"),
            ErrorCode::ReadOnly => t!("check.logged_errors.why.readonly"),
            ErrorCode::Storage => t!("check.logged_errors.why.storage"),
            ErrorCode::Allocation => t!("check.logged_errors.why.allocation"),
            ErrorCode::Unrecognized => t!("check.logged_errors.why.unrecognized"),
        }
    }

    /// What to do about it.
    fn fix(self) -> String {
        match self {
            ErrorCode::Busy => t!("check.logged_errors.fix.busy"),
            ErrorCode::Locked => t!("check.logged_errors.fix.locked"),
            ErrorCode::BusySnapshot => t!("check.logged_errors.fix.busy_snapshot"),
            ErrorCode::Constraint => t!("check.logged_errors.fix.constraint"),
            ErrorCode::Full => t!("check.logged_errors.fix.full"),
            ErrorCode::ReadOnly => t!("check.logged_errors.fix.readonly"),
            ErrorCode::Storage => t!("check.logged_errors.fix.storage"),
            ErrorCode::Allocation => t!("check.logged_errors.fix.allocation"),
            ErrorCode::Unrecognized => t!("check.logged_errors.fix.unrecognized"),
        }
    }
}

/// Every code the log recorded at least once; dated storage, integrity and allocation failures need attention.
fn logged_errors(s: &Snapshot) -> Vec<LoggedError<'_>> {
    logged_errors_from(s.log_failures(), s.taken_at.as_str(), window_seconds(s))
}

fn window_seconds(snapshot: &Snapshot) -> f64 {
    f64::from(snapshot.options.as_ref().map_or(24 * 60, |options| options.window_in_minutes())) * 60.0
}

fn logged_errors_from<'a>(
    rows: impl IntoIterator<Item = &'a LoggedFailure>,
    taken_at: &str,
    window_s: f64,
) -> Vec<LoggedError<'a>> {
    let now = parse_epoch_seconds(taken_at);
    rows.into_iter()
        .filter(|e| e.count.is_finite() && e.count > 0.0)
        .map(|failure| {
            let recent = failure
                .last_at
                .as_deref()
                .and_then(parse_epoch_seconds)
                .zip(now)
                .is_some_and(|(at, now)| at <= now && at >= now - window_s);
            let code = ErrorCode::of(&failure.code);
            LoggedError {
                failure,
                code,
                critical: recent && matches!(code, ErrorCode::Full | ErrorCode::Storage | ErrorCode::Allocation),
            }
        })
        .collect()
}

fn logged_error_finding(s: &Snapshot, error: LoggedError<'_>) -> Finding {
    let query = s.workload.as_ref().and_then(|w| w.query(&error.failure.query_id));
    let decision = evidence(error, query);
    let verdict = verdict(&decision.case);
    let words = words(&decision.case);
    kit::legacy("logged-errors", decision, verdict, words)
}

fn evidence<'a>(error: LoggedError<'a>, query: Option<&QueryStat>) -> Decision<LoggedError<'a>> {
    let e = error.failure;
    let mut decision =
        kit::decision(error, format!("{}:{}", e.query_id, e.code), subject(SubjectKind::Query, &e.query_id));
    decision.facts.workload_dependency = Some(culprit_model::finding::WorkloadDependency::Independent);
    decision.evidence.metrics = vec![
        kit::text("check.logged_errors.metric.code", &e.code),
        kit::text("check.logged_errors.metric.statement", &e.statement),
        kit::numeric("check.logged_errors.metric.records", e.count, Unit::Count),
    ];
    if let Some(query) = query {
        decision.evidence.queries = crate::support::query_refs(&[query]);
    }
    decision
}

fn verdict(error: &LoggedError<'_>) -> Verdict {
    let (severity, actionability) = if error.critical {
        (Severity::Medium, Actionability::NeedsAttention)
    } else {
        (Severity::Low, Actionability::Information)
    };
    Verdict { severity, actionability, confidence: Confidence::High, category: Category::Queries }
}

fn words(error: &LoggedError<'_>) -> Words {
    let e = error.failure;
    let count = format::count(e.count);
    let dated = match e.last_at.as_deref() {
        Some(at) => t!("check.logged_errors.summary.latest", at = at),
        None => t!("check.logged_errors.summary.undated"),
    };
    Words {
        title: t!("check.logged_errors.title", code = &e.code, count = count.clone()),
        summary: [
            error.code.why(),
            t!("check.logged_errors.summary.records"),
            dated,
            t!("check.logged_errors.summary.durations"),
        ]
        .join(" "),
        impact_label: t!("check.logged_errors.impact", count = count),
        metric_labels: vec![
            t!("check.logged_errors.metric.code"),
            t!("check.logged_errors.metric.statement"),
            t!("check.logged_errors.metric.records"),
        ],
        fix: Some(Fix { summary: error.code.fix(), sql: None, cost: None }),
        verify: vec![t!("check.logged_errors.verify")],
        ..Words::default()
    }
}

#[cfg(test)]
mod tests;

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("logged-errors", Category::Queries, kit::SQLITE);
    declaration.capabilities = &[Capability::QueryLog];
    declaration.requires = &[Requirement::Source(culprit_core::source_id::QUERY_LOG)];
    declaration.dashboard_slot = Some(culprit_model::finding::DashboardSignalSlot::LoggedErrors);
    declaration
});

struct LogInputs<'a> {
    failures: Vec<&'a LoggedFailure>,
    window_seconds: f64,
}

pub struct LoggedErrorsDiagnosis<'a>(kit::Bound<LogInputs<'a>>);

impl<'a> LoggedErrorsDiagnosis<'a> {
    pub fn from_snapshot(source: &'a Snapshot, access: culprit_core::EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&source.server.engine)?;
        access.require_owner(culprit_core::engine_ids::SQLITE)?;
        Ok(Self(kit::Bound::from_snapshot(
            source,
            LogInputs { failures: source.log_failures().collect(), window_seconds: window_seconds(source) },
        )?))
    }
}

impl<'a> Diagnosis for LoggedErrorsDiagnosis<'a> {
    type Case<'s> = LoggedError<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<Self::Case<'s>>>> {
        let input = self.0.read(scan)?;
        let workload = scan.base().fields().workload.as_ref();
        Ok(logged_errors_from(input.failures.iter().copied(), scan.taken_at().as_str(), input.window_seconds)
            .into_iter()
            .map(|error| {
                let query = workload.and_then(|w| w.query(&error.failure.query_id));
                evidence(error, query)
            })
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(LoggedErrorsDiagnosis<'_>);
