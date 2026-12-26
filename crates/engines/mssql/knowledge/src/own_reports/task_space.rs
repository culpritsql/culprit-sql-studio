//! Pages that each task allocated in tempdb: from a scan, from a saved capture, and as text and JSON.
//!
//! Only the finished report lends SQL. A raw task row never does.

use super::MssqlReport;
use crate::{
    facts::MssqlFact,
    request_work::task_space::{TaskSpaceObservation, report},
};
use culprit_check_kit::{
    own_reports::{Refused, ReportContext},
    presentation::{
        activity::mask_activity_key,
        entries::{ENTRY_LIMIT, summary},
        request_labels, statement,
        work_summary::{SourceQualification, Summary, native_work_summary},
    },
};
use culprit_model::{
    Error, Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, hide_secrets, locate_error, message,
    plan::ActivityClient, t, without_secrets,
};
use culprit_mssql_portable::{
    PROFILE,
    reports::task_space::{TaskSpaceCurrentRequest, TaskSpaceExplanation, TaskSpaceReport},
};
use culprit_protocol::{
    activity::{ActivityLock, RequestPoint, RequestSession},
    saved_report::{OwnRead, SavedRows},
};
use serde_json::{Value, json};

type Fact<Session, Lock, Source, Row> = MssqlFact<RequestPoint<Session, Lock>, Source, Row>;

pub(super) fn scanned<Session: RequestSession, Lock: ActivityLock, Source, Row>(
    context: &ReportContext<'_>,
    facts: &[&Fact<Session, Lock, Source, Row>],
) -> Option<std::result::Result<MssqlReport, Refused>> {
    let captured =
        facts.iter().find_map(|fact| if let MssqlFact::TaskSpaceRead(read) = fact { Some(read) } else { None })?;
    let refused = || Refused { source: captured.source.clone(), reason: message!("view.task_space.invalid_capture") };
    if !captured.is_valid_for_database(&context.server.database) {
        return Some(Err(refused()));
    }
    let rows: Vec<_> = captured.observations.iter().collect();
    let explained = report::explain(&rows, context.source(&captured.source), PROFILE.grammar());
    Some(explained.map(|made| MssqlReport::TaskSpace(Box::new(made))).map_err(|_| refused()))
}

pub(super) fn saved<Session: RequestSession, Lock: ActivityLock, Source, Row>(
    read: &OwnRead<'_, Fact<Session, Lock, Source, Row>>,
) -> Result<MssqlReport> {
    let tasks = read.rows.iter().map(|row| allocation(row.own()?)).collect::<Result<Vec<_>>>()?;
    let made = report::explain_capture(&tasks, &read.only_outcome()?, &read.context)?;
    Ok(MssqlReport::TaskSpace(Box::new(made)))
}

fn allocation<Request, Source, Row>(fact: &MssqlFact<Request, Source, Row>) -> Result<&TaskSpaceObservation<Request>> {
    if let MssqlFact::TaskSpace(task) = fact { Ok(task) } else { Err(locate_error!(invalid())) }
}

pub(super) fn text(report: &TaskSpaceReport) -> String {
    native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| {
            let mut fields = vec![entry.explanation.to_string()];
            if let Some(request) = &entry.current_request {
                fields.push(t!("view.task_space.current_request.title"));
                fields.push(t!(
                    "view.task_space.current_request.interval",
                    from = statement::preview(&request.observed_from),
                    until = statement::preview(&request.observed_until)
                ));
                fields.push(t!("view.task_space.current_request.qualification"));
                fields.push(statement::sql(Some(&request.statement)));
                if request.client.is_some() {
                    fields.push(request_labels::client(request.client.as_ref()));
                }
            }
            fields.push(entry.investigation.to_string());
            fields.push(entry.verify.to_string());
            (entry.title.as_str(), fields)
        }),
    )
}

pub(super) fn shown(report: &TaskSpaceReport, policy: SqlDisclosure) -> Value {
    json!({
        "title": report.title,
        "summary": report.summary,
        "source_state": report.source_state,
        "source_reason": report.source_reason.as_ref().and_then(|reason| policy.sentence(reason.localized())),
        "entries_retained": report.entries.len(),
        "entries": report.entries.iter().take(ENTRY_LIMIT).map(|entry| shown_entry(entry, policy)).collect::<Vec<_>>(),
        "limitations": report.limitations,
    })
}

fn shown_entry(entry: &TaskSpaceExplanation, policy: SqlDisclosure) -> Value {
    let mut task = entry.task.clone();
    if !policy.allows_original() {
        hide_secrets([&mut task.session_id]);
        hide_secrets([&mut task.request_id]);
    }
    json!({
        "observation_key": without_secrets(&entry.observation_key).into_owned(),
        "task": task, "activity": entry.activity,
        "title": entry.title, "explanation": entry.explanation,
        "investigation": entry.investigation, "verify": entry.verify,
        "current_request": entry.current_request.as_ref().map(|request| shown_request(request, policy)),
    })
}

fn shown_request(request: &TaskSpaceCurrentRequest, policy: SqlDisclosure) -> Value {
    json!({
        "request":mask_activity_key(&request.request),
        "request_check_bounds":{"from":request.observed_from,"until":request.observed_until},
        "statement":statement::public_json_with(&request.statement, policy),
        "client":request.client.as_ref().map(ActivityClient::shown),
        "qualification":t!("view.task_space.current_request.qualification"),
    })
}

pub(super) fn local<Session: RequestSession, Lock: ActivityLock, Source, Row>(
    report: &MssqlReport,
    rows: &dyn SavedRows<Fact<Session, Lock, Source, Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let MssqlReport::TaskSpace(report) = report;
    let entries = report
        .entries
        .iter()
        .take(ENTRY_LIMIT)
        .map(|entry| {
            let task = allocation(rows.fact(&entry.observation_key)?)?;
            let mut value = local_entry(entry);
            value["reference"] = json!(rows.reference(&entry.observation_key));
            value["native_observation"] = json!({
                "observed_at":task.observed_at,"bytes_per_page":task.bytes_per_page,
                "user_allocated_pages":task.user_allocated_pages,
                "user_deallocated_pages":task.user_deallocated_pages,
                "internal_allocated_pages":task.internal_allocated_pages,
                "internal_deallocated_pages":task.internal_deallocated_pages,
                "request_context":task.request_context(),
            });
            Ok(value)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(summary(
        &report.title,
        &report.summary,
        report.source_state,
        report.source_reason.as_deref(),
        &report.limitations,
        report.entries.len(),
        entries,
    ))
}

fn local_entry(entry: &TaskSpaceExplanation) -> Value {
    json!({
        "task":entry.task, "activity":entry.activity,
        "title":entry.title, "explanation":entry.explanation,
        "investigation":entry.investigation, "verify":entry.verify,
        "current_request":entry.current_request.as_ref().map(local_request),
    })
}

fn local_request(request: &TaskSpaceCurrentRequest) -> Value {
    json!({
        "request":request.request,
        "request_check_bounds":{"from":request.observed_from,"until":request.observed_until},
        "statement":statement::public_json(&request.statement),
        "client":Value::Null,
        "qualification":t!("view.task_space.current_request.qualification"),
    })
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
