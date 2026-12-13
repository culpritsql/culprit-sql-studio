//! Request-local durations and the independent sample of its plan.

use culprit_model::{
    i18n::{Message, MessageValue, ReportText},
    message,
};
pub mod original;
pub mod progress;

use culprit_check_kit::request_work::{RequestWorkDetails, counter_metrics};
use culprit_model::{Metric, format, key, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod identity;
pub use identity::{StatementLocator, decode_statement_identity, matches_identity, mssql_request_statement_identity};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MssqlCurrentPlanUnavailable {
    NotObserved,
    ChangedDuringRead,
    Ambiguous,
    PermissionDenied,
    Unsupported,
    NotCollected,
}

pub enum PlanReading<'a> {
    Observed { from: &'a str, until: &'a str, generation: &'a str, compiled: &'a str, available: bool },
    Unavailable { reason: MssqlCurrentPlanUnavailable },
}

pub struct RequestWorkReader<'a> {
    pub elapsed_ms: Option<i32>,
    pub cpu_ms: Option<i32>,
    pub reads: &'a Option<String>,
    pub writes: &'a Option<String>,
    pub logical_reads: &'a Option<String>,
    pub rows_returned: &'a Option<String>,
    pub plan: PlanReading<'a>,
}

pub fn not_observed() -> String {
    t!("view.current_request_work.mssql.not_observed")
}

pub fn limitations() -> Vec<ReportText> {
    vec![
        ReportText::from(message!("view.current_request_work.mssql.limit.visibility")),
        ReportText::from(message!("view.current_request_work.mssql.limit.parallel")),
        ReportText::from(message!("view.current_request_work.mssql.limit.clock")),
        ReportText::from(message!("view.current_request_work.mssql.limit.plan")),
    ]
}

pub fn details(work: RequestWorkReader<'_>) -> RequestWorkDetails {
    let mut metrics = counter_metrics([
        (key!("view.current_request_work.mssql.metric.reads"), work.reads),
        (key!("view.current_request_work.mssql.metric.writes"), work.writes),
        (key!("view.current_request_work.mssql.metric.logical_reads"), work.logical_reads),
        (key!("view.current_request_work.mssql.metric.rows"), work.rows_returned),
    ]);
    for (label, value) in [
        (key!("view.current_request_work.mssql.metric.elapsed"), work.elapsed_ms),
        (key!("view.current_request_work.mssql.metric.cpu"), work.cpu_ms),
    ] {
        if let Some(value) = value.filter(|value| *value >= 0) {
            metrics.push(Metric::said_text(label, format::duration(f64::from(value))));
        }
    }
    let mut words = vec![message!("view.current_request_work.mssql.observed")];
    if [work.elapsed_ms, work.cpu_ms].into_iter().flatten().any(|value| value < 0) {
        words.push(message!("view.current_request_work.mssql.negative_time"));
    }
    words.push(match work.plan {
        PlanReading::Observed { from, until, generation, compiled, available } => {
            metrics.extend([
                Metric::said_text(
                    key!("view.current_request_work.mssql.metric.plan_generation"),
                    format::digits(generation.to_owned()),
                ),
                Metric::said_text(key!("view.current_request_work.mssql.metric.compiled"), compiled),
            ]);
            message!(
                "view.current_request_work.mssql.plan",
                from = MessageValue::Timestamp(from.to_owned()),
                until = MessageValue::Timestamp(until.to_owned()),
                payload = MessageValue::keyword(if available { "available" } else { "other" })
            )
        }
        PlanReading::Unavailable { reason } => message!(
            "view.current_request_work.mssql.plan_unavailable",
            reason = MessageValue::keyword(match reason {
                MssqlCurrentPlanUnavailable::NotObserved => "other",
                MssqlCurrentPlanUnavailable::ChangedDuringRead => "changed",
                MssqlCurrentPlanUnavailable::Ambiguous => "ambiguous",
                MssqlCurrentPlanUnavailable::PermissionDenied => "denied",
                MssqlCurrentPlanUnavailable::Unsupported => "unsupported",
                MssqlCurrentPlanUnavailable::NotCollected => "not-collected",
            })
        ),
    });
    RequestWorkDetails {
        explanation: Message::paragraph(words).into(),
        metrics,
        investigation: ReportText::from(message!("view.current_request_work.mssql.investigate")),
        verify: ReportText::from(message!("view.current_request_work.mssql.verify")),
    }
}

/// Summary for admitted participants. A zero count represents an observed empty read.
pub fn participant_summary(participants: usize, waiting: usize) -> String {
    use culprit_model::{format, t};
    if participants == 0 {
        t!("view.request_memory.summary.empty")
    } else {
        t!(
            "view.request_memory.summary.participants",
            n = participants,
            count = format::count(participants as f64),
            waiting = format::count(waiting as f64),
            granted = format::count((participants - waiting) as f64)
        )
    }
}

pub mod memory;
pub mod participant;
pub mod task_space;

pub mod workers;

pub mod compiler;

pub mod page_waits;

pub mod execution_profile;
