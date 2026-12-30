//! Who holds query memory and who waits for it: from a scan, from a saved capture, and as JSON.

use super::{MssqlReport, explained};
use crate::{
    facts::{
        MssqlFact,
        scan::{self, OwnScan},
    },
    request_work::memory::{
        ExecutionGrantObservation, GrantStatementRelationship, focused::ActivityRequestMemoryFocusResult,
        report::RequestMemoryEvidence,
    },
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext},
    presentation::{
        activity::mask_activity_key,
        entries::{ENTRY_LIMIT, summary},
        participant::participant_for,
    },
};
use culprit_model::{
    Error, Result,
    disclosure::SqlDisclosure,
    error_detail::DeliveryProblem,
    locate_error, message,
    reports::memory_participants::{MemoryParticipantExplanation, MemoryParticipantsReport},
    t, without_secrets,
};
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::{
    activity::{ActivityLock, RequestPoint, RequestSession},
    saved_report::{OwnRead, SavedRows},
};
use serde_json::{Value, json};

type Fact<Session, Lock, Source, Row> = MssqlFact<RequestPoint<Session, Lock>, Source, Row>;

pub(super) fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let made = scan::request_memory(scan).and_then(|read| {
        let report = if read.is_valid_for_database(&context.server.database) {
            let rows: Vec<_> = read.observations.iter().collect();
            RequestMemoryEvidence { context: &read.context, observations: &rows }
                .explain_in(context.source(&read.source), context.access)
        } else {
            Err(locate_error!(invalid()))
        };
        explained(&read.source, message!("view.request_memory.invalid_capture"), report)
    });
    Explained::from(made).map(|made| MssqlReport::RequestMemory(Box::new(made)))
}

pub(super) fn saved<Session: RequestSession, Lock: ActivityLock, Source, Row>(
    read: &OwnRead<'_, Fact<Session, Lock, Source, Row>>,
) -> Result<MssqlReport> {
    let grants = read.rows.iter().map(|row| reservation(row.own()?)).collect::<Result<Vec<_>>>()?;
    let evidence = RequestMemoryEvidence { context: &read.context, observations: &grants };
    Ok(MssqlReport::RequestMemory(Box::new(evidence.explain_capture(&read.only_outcome()?)?)))
}

fn reservation<Request, Source, Row>(
    fact: &MssqlFact<Request, Source, Row>,
) -> Result<&ExecutionGrantObservation<Request>> {
    if let MssqlFact::ExecutionGrant(grant) = fact { Ok(grant) } else { Err(locate_error!(invalid())) }
}

/// What a window over the archive lists beside the memory that other engines report.
pub(super) fn in_window(report: &MssqlReport) -> Option<&MemoryParticipantsReport> {
    if let MssqlReport::RequestMemory(report) = report { Some(report) } else { None }
}

pub(super) fn shown(report: &MemoryParticipantsReport, policy: SqlDisclosure) -> Value {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        json!({
            "observation_key": without_secrets(&entry.observation_key).into_owned(),
            "qualified_request": entry.qualified_request.as_ref().map(mask_activity_key),
            "mechanism": entry.mechanism,
            "title": entry.title, "explanation": entry.explanation,
            "investigation": entry.investigation, "verify": entry.verify,
        })
    });
    json!({
        "title": report.title,
        "summary": report.summary,
        "source_state": report.source_state,
        "source_reason": report.source_reason.as_ref().and_then(|reason| policy.sentence(reason.localized())),
        "entries_retained": report.entries.len(),
        "entries": entries.collect::<Vec<_>>(),
        "limitations": report.limitations,
    })
}

pub(super) fn local<Session: RequestSession, Lock: ActivityLock, Source, Row>(
    report: &MssqlReport,
    rows: &dyn SavedRows<Fact<Session, Lock, Source, Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let MssqlReport::RequestMemory(report) = report else { return Err(locate_error!(invalid())) };
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let mut value = local_entry(entry, reservation(rows.fact(&entry.observation_key)?)?)?;
        value["reference"] = json!(rows.reference(&entry.observation_key));
        Ok(value)
    });
    let mut value = summary(
        &report.title,
        &report.summary,
        report.source_state,
        report.source_reason.as_deref(),
        &report.limitations,
        report.entries.len(),
        entries.collect::<Result<Vec<_>>>()?,
    );
    let focused = match rows.scope()? {
        Some(MssqlFact::FocusedRequestMemoryScope { result }) => Some(result.as_ref()),
        _ => None,
    };
    if let Some(result) = focused {
        value["focus_source"] = json!(result.source);
        value["focus_membership"] = json!(result.membership);
    }
    value["original_participant_context"] = json!(focused.and_then(original_participant));
    Ok(value)
}

fn local_entry<Session: RequestSession, Lock: ActivityLock>(
    entry: &MemoryParticipantExplanation,
    grant: &ExecutionGrantObservation<RequestPoint<Session, Lock>>,
) -> Result<Value> {
    let participant = qualified_request(entry, grant)?.map(|request| {
        let is_current = grant.statement_relationship == GrantStatementRelationship::ObservedCurrentStatement;
        participant_for(request, &grant.observed_at, is_current.then_some(&request.statement), &crate::ID)
    });
    let wait = grant.request.as_ref().and_then(|request| request.wait.as_ref());
    Ok(json!({
        "title":entry.title,"explanation":entry.explanation,
        "investigation":entry.investigation,"verify":entry.verify,
        "mechanism":entry.mechanism,"qualified_request":entry.qualified_request,
        "native_observation":{
            "observed_at":grant.observed_at,"state":grant.state,"scope":grant.scope,
            "request_wait":wait.map(|wait| json!({"native_type":wait.native_type,"elapsed_ms":wait.elapsed_ms})),
            "request_association":grant.request_association,"statement_relationship":grant.statement_relationship,
            "requested_kibibytes":grant.requested_kibibytes,"required_kibibytes":grant.required_kibibytes,
            "granted_kibibytes":grant.granted_kibibytes,"used_kibibytes":grant.used_kibibytes,
            "maximum_used_kibibytes":grant.maximum_used_kibibytes,"ideal_kibibytes":grant.ideal_kibibytes,
            "wait_ms":grant.wait_ms,
            "resource_observation":resource(grant),
            "workload_group_tempdb":workload_group_tempdb(grant),
        },
        "participant_context":participant,
    }))
}

/// The request that the reservation belongs to. A report that names another one doesn't fit its rows.
fn qualified_request<'a, Session, Lock>(
    entry: &MemoryParticipantExplanation,
    grant: &'a ExecutionGrantObservation<RequestPoint<Session, Lock>>,
) -> Result<Option<&'a RequestPoint<Session, Lock>>> {
    if entry.observation_identity != grant.identity {
        return Err(invalid());
    }
    let Some(key) = &entry.qualified_request else { return Ok(None) };
    let request = grant.request.as_ref().filter(|request| &request.key == key);
    request.map(Some).ok_or_else(invalid)
}

fn resource<Request>(grant: &ExecutionGrantObservation<Request>) -> Value {
    grant.resource_observation.as_ref().map_or(Value::Null, |resource| {
        json!({
            "qualification":t!("view.request_memory.resource.limit"),
            "available_kibibytes":resource.available_kibibytes,
            "granted_kibibytes":resource.granted_kibibytes,
            "grantee_count":resource.grantee_count,"waiter_count":resource.waiter_count,
        })
    })
}

fn workload_group_tempdb<Request>(grant: &ExecutionGrantObservation<Request>) -> Value {
    grant.workload_group_tempdb.as_ref().map_or(Value::Null, |group| {
        json!({
            "qualification":t!("view.request_memory.tempdb.limit"),
            "group_id":group.group_id,"pool_id":group.pool_id,
            "statistics_started_without_offset":group.statistics_started_without_offset,
            "current_kibibytes":group.current_kibibytes,"peak_kibibytes":group.peak_kibibytes,
            "limit_violations":group.limit_violations,
            "stored_limits":group.stored_limits.as_ref().map(|limits|json!({
                "fixed_mebibytes":limits.fixed_mebibytes,"percent":limits.percent,
            })),
            "limits_need":group.limits_need,
        })
    })
}

/// The request that the read was about, as it was when somebody asked. The read itself doesn't show it, only that it is
/// the same one.
fn original_participant<Session: RequestSession, Lock: ActivityLock>(
    result: &ActivityRequestMemoryFocusResult<RequestPoint<Session, Lock>>,
) -> Option<Value> {
    let focus = &result.focus;
    (result.source == FocusSourceState::Matched).then(|| {
        let request = &focus.original;
        participant_for(request, &focus.original_observed_at, Some(&request.statement), &focus.target.engine())
    })
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
