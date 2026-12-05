//! The `logged-errors` check: SQL errors an application's structured query log recorded, by their code.

use crate::analysis::checks::config::kit;
use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use std::sync::LazyLock;

use crate::analysis::checks::queries::*;
use crate::analysis::evidence::{Observation, Requirement as Evidence};
use crate::operations::LoggedFailure;
use culprit_model::t;
pub use culprit_sqlite_knowledge::checks::LoggedError;
use culprit_sqlite_knowledge::checks::{LogFailureReading, assess_log_failure, logged_error_words};

pub fn logged_errors_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.logged_errors.info.title"),
        category: Category::Queries,
        engines: vec![crate::engine_ids::SQLITE],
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
        .filter_map(|failure| {
            assess_log_failure(
                LogFailureReading {
                    query_id: &failure.query_id,
                    code: &failure.code,
                    statement: &failure.statement,
                    count: failure.count,
                    last_at: failure.last_at.as_deref(),
                },
                now,
                window_s,
                false,
            )
        })
        .collect()
}

fn logged_error_finding(s: &Snapshot, error: LoggedError<'_>) -> Finding {
    let query = s.workload.as_ref().and_then(|w| w.query(error.failure.query_id));
    let decision = evidence(error, query.map(|query| query.id.as_str()));
    let verdict = verdict(&decision.case);
    let words = logged_error_words(&decision.case);
    kit::assemble_finding("logged-errors", decision, verdict, words)
}

fn evidence<'a>(error: LoggedError<'a>, query: Option<&str>) -> Decision<LoggedError<'a>> {
    let e = error.failure;
    let mut decision =
        kit::decision(error, format!("{}:{}", e.query_id, e.code), subject(SubjectKind::Query, e.query_id));
    decision.facts.workload_dependency = Some(culprit_model::finding::WorkloadDependency::Independent);
    decision.facts.signal_slot = Some(culprit_model::finding::DashboardSignalSlot::LoggedErrors);
    decision.evidence.metrics = vec![
        kit::text("check.logged_errors.metric.code", e.code),
        kit::text("check.logged_errors.metric.statement", e.statement),
        kit::numeric("check.logged_errors.metric.records", e.count, Unit::Count),
    ];
    if let Some(query) = query {
        decision.evidence.queries.push(QueryRef { id: query.to_owned(), plan_node: None, note: None });
    }
    decision
}

fn verdict(error: &LoggedError<'_>) -> Verdict {
    let (severity, actionability) = error.verdict();
    Verdict { severity, actionability, confidence: Confidence::High, category: Category::Queries }
}

#[cfg(test)]
mod tests;

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("logged-errors", Category::Queries, kit::SQLITE);
    declaration.capabilities = &[Capability::QueryLog];
    declaration.requires = &[Requirement::Source(crate::source_id::QUERY_LOG)];
    declaration.dashboard_slot = Some(culprit_model::finding::DashboardSignalSlot::LoggedErrors);
    declaration
});

struct LogInputs<'a> {
    failures: Vec<&'a LoggedFailure>,
    window_seconds: f64,
}

pub struct LoggedErrorsDiagnosis<'a>(kit::Bound<LogInputs<'a>>);

impl<'a> LoggedErrorsDiagnosis<'a> {
    pub fn from_snapshot(source: &'a Snapshot, access: crate::EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&source.server.engine)?;
        access.require_owner(crate::engine_ids::SQLITE)?;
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
                let query = workload.and_then(|w| w.query(error.failure.query_id));
                evidence(error, query.map(|query| query.id.as_str()))
            })
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        logged_error_words(case)
    }
}

culprit_check_kit::diagnose!(LoggedErrorsDiagnosis<'_>);
