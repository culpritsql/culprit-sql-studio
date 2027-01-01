//! Native scalar decoding only; commands/messages and historical-to-current definition joins are omitted.
use super::*;
use crate::agent_jobs::{
    AgentRow, MAX_SERVICES as MAX_MSSQL_AGENT_SERVICES, MssqlAgentContext, MssqlAgentContextBound, MssqlAgentHistory,
    MssqlAgentJob, MssqlAgentJobActivity, MssqlAgentService, MssqlAgentSession, MssqlAgentStep,
};
use crate::row::{boolean, optional_counter, optional_signed_integer, signed_integer};
use culprit_model::{time::canonical_time, without_secrets};
use culprit_protocol::CollectionStop;

/// A person writes the names of jobs and steps, and can put a password in one.
fn label(row: &NativeRow, name: &str) -> Result<String> {
    Ok(without_secrets(&text(row, name)?).into_owned())
}

pub(super) fn job(row: &NativeRow) -> Result<AgentRow> {
    let session = optional_counter(row, "activity_session_id")?;
    let activity = match session {
        Some(agent_session_id) => Some(MssqlAgentJobActivity {
            agent_session_id,
            requested_without_offset: optional_text(row, "requested_without_offset")?,
            request_source: optional_text(row, "request_source")?,
            queued_without_offset: optional_text(row, "queued_without_offset")?,
            started_without_offset: optional_text(row, "started_without_offset")?,
            stopped_without_offset: optional_text(row, "stopped_without_offset")?,
            last_executed_step_id: optional_counter(row, "last_executed_step_id")?,
            last_executed_step_without_offset: optional_text(row, "last_step_without_offset")?,
            next_scheduled_without_offset: optional_text(row, "next_scheduled_without_offset")?,
        }),
        None => {
            for name in [
                "requested_without_offset",
                "request_source",
                "queued_without_offset",
                "started_without_offset",
                "stopped_without_offset",
                "last_step_without_offset",
                "next_scheduled_without_offset",
            ] {
                if optional_text(row, name)?.is_some() {
                    return Err(invalid_data());
                }
            }
            if optional_counter(row, "last_executed_step_id")?.is_some() {
                return Err(invalid_data());
            }
            None
        }
    };
    let point = MssqlAgentJob {
        observed_at: at(row)?,
        job_id: text(row, "job_id")?,
        name: label(row, "name")?,
        enabled: boolean(row, "enabled")?,
        start_step_id: count(row, "start_step_id")?,
        version_number: count(row, "version_number")?,
        created_without_offset: optional_text(row, "created_without_offset")?,
        modified_without_offset: optional_text(row, "modified_without_offset")?,
        activity,
    };
    Ok(AgentRow::Job(point))
}
pub(super) fn step(row: &NativeRow) -> Result<AgentRow> {
    Ok(AgentRow::Step(MssqlAgentStep {
        observed_at: at(row)?,
        job_id: text(row, "job_id")?,
        step_id: count(row, "step_id")?,
        name: label(row, "step_name")?,
        subsystem: text(row, "subsystem")?,
        database_name: optional_text(row, "database_name")?,
    }))
}
pub(super) fn history(row: &NativeRow) -> Result<AgentRow> {
    Ok(AgentRow::History(MssqlAgentHistory {
        observed_at: at(row)?,
        job_id: text(row, "job_id")?,
        instance_id: count(row, "instance_id")?,
        record_before: optional_counter(row, "record_before")?,
        step_id: count(row, "step_id")?,
        stored_step_name: optional_text(row, "step_name")?.map(|name| without_secrets(&name).into_owned()),
        run_status: crate::row::code::<i32>(row, "run_status")?,
        run_date: signed_code(row, "run_date")?,
        run_time: signed_code(row, "run_time")?,
        run_duration: signed_code(row, "run_duration")?,
        sql_message_id: signed_code(row, "sql_message_id")?,
        sql_severity: signed_code(row, "sql_severity")?,
        retries_attempted: signed_code(row, "retries_attempted")?,
        reported_server: optional_text(row, "server")?,
    }))
}
pub(super) fn context(rows: &[NativeRow], bound: MssqlAgentContextBound) -> Result<MssqlAgentContext> {
    let first = rows.first().ok_or_else(invalid_data)?;
    if rows.len() > MAX_MSSQL_AGENT_SERVICES {
        return Err(CollectionStop::RowLimit.error());
    }
    let observed_at = at(first)?;
    let observed_session = session(first)?;
    let mut services = Vec::new();
    for row in rows {
        if at(row)? != observed_at || session(row)? != observed_session {
            return Err(invalid_data());
        }
        if let Some(name) = optional_text(row, "servicename")? {
            services.push(MssqlAgentService {
                name,
                status: crate::row::optional_code::<i32>(row, "service_status")?,
                started_with_offset: optional_text(row, "started_with_offset")?,
            });
        } else if optional_signed_integer(row, "service_status")?.is_some()
            || optional_text(row, "started_with_offset")?.is_some()
        {
            return Err(invalid_data());
        }
    }
    // Even a sort of three rows waits when no query gets memory any more, so the server doesn't sort them.
    services.sort_by(|left, right| left.name.cmp(&right.name));
    let point = MssqlAgentContext {
        observed_at,
        bound,
        session: observed_session,
        services_limited: services.len() == MAX_MSSQL_AGENT_SERVICES,
        services,
    };
    point.is_valid().then_some(point).ok_or_else(invalid_data)
}
fn session(row: &NativeRow) -> Result<Option<MssqlAgentSession>> {
    let id = optional_counter(row, "session_id")?;
    let started = optional_text(row, "agent_started_without_offset")?;
    match (id, started) {
        (None, None) => Ok(None),
        (Some(session_id), started_without_offset) => {
            Ok(Some(MssqlAgentSession { session_id, started_without_offset }))
        }
        _ => Err(invalid_data()),
    }
}
fn count(row: &NativeRow, name: &str) -> Result<String> {
    i32::try_from(integer(row, name)?).map(|value| value.to_string()).map_err(|_| invalid_data())
}
fn at(row: &NativeRow) -> Result<culprit_model::UtcInstant> {
    culprit_model::UtcInstant::parse(&canonical_time(&text(row, "observed_at")?)?)
}
fn signed_code(row: &NativeRow, name: &str) -> Result<String> {
    i32::try_from(signed_integer(row, name)?).map(|value| value.to_string()).map_err(|_| invalid_data())
}
