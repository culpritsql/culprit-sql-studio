//! Native request counters keep their own lifetime; cache-generation samples do not attest an earlier executor.
use crate::analysis::views::current_request_work::{Details, build_entry, counter_metrics};
use crate::{
    CurrentRequestWorkEntry, ObservationBody,
    facts::{EngineFact, MssqlFact},
    telemetry::*,
};
use culprit_model::{Metric, Result, format, key, t};

pub(crate) fn profile_limitations(profile: CurrentRequestWorkProfile, out: &mut Vec<String>) {
    if profile == CurrentRequestWorkProfile::MssqlRequest {
        out.extend(limitations());
    }
}

pub(crate) fn not_observed_summary(profile: CurrentRequestWorkProfile) -> Option<String> {
    (profile == CurrentRequestWorkProfile::MssqlRequest).then(|| t!("view.current_request_work.mssql.not_observed"))
}

pub(crate) fn try_entry(body: &ObservationBody) -> Option<Result<CurrentRequestWorkEntry>> {
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::CurrentRequestWork(row))) = body else {
        return None;
    };
    Some(row.key().map(|observation_key| {
        build_entry(
            observation_key,
            row.observed_at.clone(),
            row.actor.clone(),
            row.database.clone(),
            row.scope,
            row.statement_identity.clone(),
            row.statement.clone(),
            None,
            details(&row.work),
        )
    }))
}

fn limitations() -> Vec<String> {
    vec![
        t!("view.current_request_work.mssql.limit.visibility"),
        t!("view.current_request_work.mssql.limit.parallel"),
        t!("view.current_request_work.mssql.limit.clock"),
        t!("view.current_request_work.mssql.limit.plan"),
    ]
}

fn details(work: &MssqlCurrentRequestWork) -> Details {
    let mut metrics = counter_metrics([
        (key!("view.current_request_work.mssql.metric.reads"), &work.reads),
        (key!("view.current_request_work.mssql.metric.writes"), &work.writes),
        (key!("view.current_request_work.mssql.metric.logical_reads"), &work.logical_reads),
        (key!("view.current_request_work.mssql.metric.rows"), &work.rows_returned),
    ]);
    for (label, value) in [
        (key!("view.current_request_work.mssql.metric.elapsed"), work.elapsed_ms),
        (key!("view.current_request_work.mssql.metric.cpu"), work.cpu_ms),
    ] {
        if let Some(value) = value.filter(|value| *value >= 0) {
            metrics.push(Metric::said_text(label, format::duration(f64::from(value))));
        }
    }
    let mut words = vec![t!("view.current_request_work.mssql.observed")];
    if [work.elapsed_ms, work.cpu_ms].into_iter().flatten().any(|value| value < 0) {
        words.push(t!("view.current_request_work.mssql.negative_time"));
    }
    words.push(match &work.current_plan {
        MssqlCurrentRequestPlan::Observed { observed_from, observed_until, context, plan } => {
            metrics.extend([
                Metric::said_text(
                    key!("view.current_request_work.mssql.metric.plan_generation"),
                    format::digits(context.identity.plan_generation.clone()),
                ),
                Metric::said_text(
                    key!("view.current_request_work.mssql.metric.compiled"),
                    &context.identity.created_without_offset,
                ),
            ]);
            t!(
                "view.current_request_work.mssql.plan",
                from = observed_from,
                until = observed_until,
                payload = if plan.is_available() { "available" } else { "unavailable" }
            )
        }
        MssqlCurrentRequestPlan::Unavailable { reason } => t!(
            "view.current_request_work.mssql.plan_unavailable",
            reason = match reason {
                MssqlCurrentPlanUnavailable::NotObserved => "not-observed",
                MssqlCurrentPlanUnavailable::ChangedDuringRead => "changed",
                MssqlCurrentPlanUnavailable::Ambiguous => "ambiguous",
                MssqlCurrentPlanUnavailable::PermissionDenied => "denied",
                MssqlCurrentPlanUnavailable::Unsupported => "unsupported",
                MssqlCurrentPlanUnavailable::NotCollected => "not-collected",
            }
        ),
    });
    Details {
        explanation: words.join(" "),
        metrics,
        investigation: t!("view.current_request_work.mssql.investigate"),
        verify: t!("view.current_request_work.mssql.verify"),
    }
}
