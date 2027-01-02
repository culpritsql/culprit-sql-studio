//! Request-local durations and the independent sample of its plan.

use culprit_model::{
    i18n::{Message, MessageValue, ReportText},
    message,
};
pub mod original;
pub mod progress;

use crate::{facts::MssqlFact, read_sources::activity::MSSQL_CURRENT_REQUEST_WORK};
use culprit_check_kit::request_work::{OwnRequestWork, RequestWorkDetails, RequestWorkGuidance, counter_metrics};
use culprit_model::{ActivityKey, ActivityScopeBasis, Metric, NativeIdentity, format, key};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod identity;
pub use identity::{
    StatementLocator, decode_statement_identity, matches_identity, mssql_code_phase, mssql_module, mssql_module_around,
    mssql_module_of_handle, mssql_request_code, mssql_request_code_identity, mssql_request_statement_identity,
    mssql_text_identity, name_lookup, object_lookup,
};
pub(crate) use identity::{names_a_statement, own_object_lookup, works_there};
mod run_key;
pub(crate) use run_key::run_keys;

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
    /// The question about the plan keeps it in a table, and tempdb had no page for that.
    TempdbFull,
}

impl<Request, Source, Row> OwnRequestWork for MssqlFact<Request, Source, Row> {
    fn request_source() -> &'static str {
        MSSQL_CURRENT_REQUEST_WORK.id
    }

    fn identifies_request(actor: &ActivityKey, scope: ActivityScopeBasis, statement: &NativeIdentity) -> bool {
        matches_identity(actor, scope, statement)
    }

    fn request_guidance(_: &[&Self]) -> RequestWorkGuidance {
        let mut guidance = RequestWorkGuidance::new(message!("view.current_request_work.mssql.not_observed"));
        guidance.scope = vec![
            ReportText::from(message!("view.current_request_work.mssql.limit.visibility")),
            ReportText::from(message!("view.current_request_work.mssql.limit.parallel")),
            ReportText::from(message!("view.current_request_work.mssql.limit.clock")),
            ReportText::from(message!("view.current_request_work.mssql.limit.plan")),
        ];
        guidance
    }
}

/// What the numbers of a run mean before SQL Server has counted one.
pub(crate) fn no_finished_run() -> Message {
    message!("view.current_request_work.mssql.no_finished_run")
}

impl original::MssqlRunsMissing {
    /// Beside a plan that nothing is compared with.
    pub(crate) fn of_a_plan(&self) -> Vec<Message> {
        match self {
            Self::Refused { refusal } => vec![message!("view.statement_plans.runs_hidden"), refusal.message()],
            Self::NotInTime { limit_ms } => vec![message!(
                "view.statement_plans.runs_not_in_time",
                limit = MessageValue::Duration(f64::from(*limit_ms))
            )],
        }
    }

    /// Beside a request at work.
    pub(crate) fn words(&self) -> Vec<Message> {
        match self {
            Self::Refused { refusal } => {
                vec![message!("view.current_request_work.mssql.runs_hidden"), refusal.message()]
            }
            Self::NotInTime { limit_ms } => vec![message!(
                "view.current_request_work.mssql.runs_not_in_time",
                limit = MessageValue::Duration(f64::from(*limit_ms))
            )],
        }
    }
}

impl culprit_check_kit::request_work::ExplainRequestWork for original::MssqlCurrentRequestWorkObservation {
    fn explain_request_work(&self) -> RequestWorkDetails {
        let work = &self.work;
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
        match &work.current_plan {
            original::MssqlCurrentRequestPlan::Observed { context, .. } => metrics.extend([
                Metric::said_text(
                    key!("view.current_request_work.mssql.metric.plan_generation"),
                    format::digits(context.identity.plan_generation.clone()),
                ),
                Metric::said_text(
                    key!("view.current_request_work.mssql.metric.compiled"),
                    &context.identity.created_without_offset,
                ),
            ]),
            original::MssqlCurrentRequestPlan::NoFinishedRun { .. } => words.push(no_finished_run()),
            original::MssqlCurrentRequestPlan::RunsUnknown { missing, .. } => words.extend(missing.words()),
            original::MssqlCurrentRequestPlan::Unavailable { reason } => words.push(message!(
                "view.current_request_work.mssql.plan_unavailable",
                reason = MessageValue::keyword(match reason {
                    MssqlCurrentPlanUnavailable::NotObserved => "other",
                    MssqlCurrentPlanUnavailable::ChangedDuringRead => "changed",
                    MssqlCurrentPlanUnavailable::Ambiguous => "ambiguous",
                    MssqlCurrentPlanUnavailable::PermissionDenied => "denied",
                    MssqlCurrentPlanUnavailable::Unsupported => "unsupported",
                    MssqlCurrentPlanUnavailable::NotCollected => "not-collected",
                    MssqlCurrentPlanUnavailable::TempdbFull => "tempdb",
                })
            )),
        }
        if let Some(shown) = work.current_plan.shown() {
            words.push(message!(
                "view.current_request_work.mssql.plan",
                from = MessageValue::Timestamp(shown.observed_from.to_owned()),
                until = MessageValue::Timestamp(shown.observed_until.to_owned()),
                payload = MessageValue::keyword(if shown.plan.is_available() { "available" } else { "other" })
            ));
        }
        RequestWorkDetails {
            title: None,
            explanation: Message::paragraph(words).into(),
            metrics,
            investigation: ReportText::from(message!("view.current_request_work.mssql.investigate")),
            verify: ReportText::from(message!("view.current_request_work.mssql.verify")),
        }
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

pub mod asked_texts;
pub mod lock_proof;
pub mod memory;
pub mod participant;
mod promised;
pub mod task_space;

pub mod workers;

pub mod compiler;

pub mod page_waits;

pub mod execution_profile;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::page_waits;
    use culprit_check_kit::request_work::ExplainRequestWork;
    use culprit_model::{
        ActivityScopeBasis,
        plan::{DefinitionPayload, PayloadUnavailable},
        t,
    };

    /// The server's time counters are signed and can wrap in a request that runs for weeks.
    #[test]
    fn a_negative_time_is_mentioned_and_never_shown_as_a_duration() {
        for (elapsed, cpu, durations, mentioned) in [
            (None, None, 0, false),
            (Some(0), Some(7), 2, false),
            (Some(-1), Some(7), 1, true),
            (Some(7), Some(-1), 1, true),
            (Some(-1), Some(-1), 0, true),
        ] {
            let details = observation(elapsed, cpu).explain_request_work();
            assert_eq!(details.metrics.len(), durations, "{elapsed:?} {cpu:?}");
            let words = t!("view.current_request_work.mssql.negative_time");
            assert_eq!(details.explanation.as_str().contains(&words), mentioned, "{elapsed:?} {cpu:?}");
        }
    }

    #[test]
    fn a_run_that_nothing_can_be_compared_with_says_so_and_shows_no_generation() {
        let words = t!("view.current_request_work.mssql.no_finished_run");
        let mut first = observation(Some(7), Some(7));
        assert!(!first.explain_request_work().explanation.as_str().contains(&words));
        first.work.current_plan = original::MssqlCurrentRequestPlan::NoFinishedRun {
            observed_from: "2026-11-13T10:00:00Z".into(),
            observed_until: "2026-11-13T10:00:01Z".into(),
            origin: culprit_model::workload::StatementOrigin::Application,
            plan: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        };
        let details = first.explain_request_work();
        assert!(details.explanation.as_str().contains(&words));
        assert_eq!(details.metrics.len(), 2, "its two durations");
    }

    fn observation(elapsed_ms: Option<i32>, cpu_ms: Option<i32>) -> original::MssqlCurrentRequestWorkObservation {
        original::MssqlCurrentRequestWorkObservation {
            observed_at: "2026-11-13T10:00:00Z".into(),
            actor: page_waits::request("42").key,
            database: "sample".into(),
            scope: ActivityScopeBasis::RequestDatabase,
            statement_identity: mssql_request_statement_identity("AB12", 0, -1, 5).unwrap(),
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            work: Box::new(original::MssqlCurrentRequestWork {
                native_database_id: 5,
                database_writable: None,
                checked_until: "2026-11-13T10:00:01Z".into(),
                elapsed_ms,
                cpu_ms,
                reads: None,
                writes: None,
                logical_reads: None,
                rows_returned: None,
                request_plan: None,
                current_plan: original::MssqlCurrentRequestPlan::Unavailable {
                    reason: MssqlCurrentPlanUnavailable::NotObserved,
                },
            }),
        }
    }
}
