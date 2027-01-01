//! Native facts are decoded once. Unredacted statement text stays private until a consumer projects it.
use super::{ActivityRecord, NativeStatement, PreviousBatchLocator, RequestLocator, resources};
use crate::activity::MssqlActivityPoint;
use crate::request_work::mssql_code_phase;
use crate::row::{NativeRow, Val};
use crate::row::{
    RowError, decode_row, invalid_data, optional_code, optional_count, optional_counter, optional_text, out_of_range,
    text,
};
use crate::sql_time::native_time;
use culprit_model::error::ExpectedValue;
use culprit_model::plan::{ActivityClient, DefinitionPayload, PayloadUnavailable};
use culprit_model::{ActivityKey, ClientName, Engine, NativeActivityIdentity, Result, StatementMaintenance};
use culprit_protocol::activity::{ActivityCounters, ActivityWait};
use culprit_protocol::{ActivityBlockingStatus, ActivityWaitOwner, TransactionWaitOwner, UnknownWaitOwner};

pub use crate::activity::reads::fields::{age, value};
use crate::activity::reads::{fields::age_since, roster::Presence};

fn generation(row: &NativeRow, name: &str) -> Result<String> {
    native_time(&text(row, name)?)
}
fn counters(row: &NativeRow, prefix: &str) -> Result<ActivityCounters, RowError> {
    Ok(ActivityCounters {
        cpu_ms: optional_count(row, &format!("{prefix}_cpu_ms"))?,
        logical_reads: optional_count(row, &format!("{prefix}_logical_reads"))?,
        physical_reads: optional_count(row, &format!("{prefix}_physical_reads"))?,
        writes: optional_count(row, &format!("{prefix}_writes"))?,
        ..Default::default()
    })
}
pub fn record(row: &NativeRow) -> Result<Option<ActivityRecord>, RowError> {
    record_using(row, None, &culprit_mssql_portable::GRAMMAR)
}

/// The request or session of one row. A number that is out of range costs only itself, and the record names its column.
pub fn request(row: &NativeRow, engine: Engine) -> Result<Option<ActivityRecord>> {
    Ok(request_with(row, engine, |_| Ok(()))?.map(|(record, ())| record))
}

/// The same with what `decode_rest` takes from the other columns of the row.
pub fn request_with<T>(
    row: &NativeRow,
    engine: Engine,
    decode_rest: impl FnMut(&NativeRow) -> Result<T, RowError>,
) -> Result<Option<(ActivityRecord, T)>> {
    request_of(row, None, engine, decode_rest)
}

/// The same for a poll, which knows from its first statement whom it asked about.
pub(super) fn polled(row: &NativeRow, presence: &Presence, engine: Engine) -> Result<Option<ActivityRecord>> {
    Ok(request_of(row, Some(presence), engine, |_| Ok(()))?.map(|(record, ())| record))
}

fn request_of<T>(
    row: &NativeRow,
    known: Option<&Presence>,
    engine: Engine,
    mut decode_rest: impl FnMut(&NativeRow) -> Result<T, RowError>,
) -> Result<Option<(ActivityRecord, T)>> {
    let (read, unread) = decode_row(row, |row| {
        let Some(record) = record_using(row, known, engine.grammar())? else { return Ok(None) };
        Ok(Some((record, decode_rest(row)?)))
    })?;
    Ok(read.map(|(record, rest)| (ActivityRecord { unread, ..record }, rest)))
}

/// Without a roster the row itself says where its session belongs.
fn record_using(
    row: &NativeRow,
    known: Option<&Presence>,
    grammar: &'static culprit_model::dialect::GrammarProfile,
) -> Result<Option<ActivityRecord>, RowError> {
    let Some(session) = optional_counter(row, "session_id")? else {
        return Ok(None);
    };
    let presence = &known.map_or_else(|| Presence::in_row(row), |known| Ok(known.clone()))?;
    let request = optional_counter(row, "request_id")?
        .map(|id| {
            Ok::<_, culprit_model::Error>(NativeActivityIdentity {
                id,
                generation: generation(row, "request_generation")?,
            })
        })
        .transpose()?;
    let idle = request.is_none() && !presence.has_request;
    let native_type = optional_text(row, "wait_type")?;
    let waiting_on_lock =
        native_type.as_deref().filter(|wait| crate::activity::waits::is_lock_wait_type(wait)).map(|_| true);
    let owner = owner(row)?;
    let wait = if native_type.is_some() || owner.is_some() {
        Some(ActivityWait {
            class: native_type.as_deref().and_then(crate::activity::waits::activity_wait_class),
            identified_resources: resources::identify(
                native_type.as_deref(),
                optional_text(row, "wait_resource")?.as_deref(),
            ),
            resources: None,
            native_type,
            elapsed_ms: optional_count(row, "wait_ms")?,
            owners: owner.into_iter().collect(),
        })
    } else {
        None
    };
    let current_locator = request.as_ref().map(|_| request_locator(row)).transpose()?.flatten();
    let command = optional_text(row, "command")?;
    let waits_for = wait.as_ref().and_then(|wait| wait.native_type.as_deref());
    let mut code = current_locator.as_ref().and_then(RequestLocator::code);
    if let Some(code) = &mut code {
        code.phase = mssql_code_phase(code, command.as_deref(), waits_for);
    }
    let key = ActivityKey {
        session: NativeActivityIdentity { id: session, generation: generation(row, "session_generation")? },
        transaction: presence.transaction.as_ref().filter(|_| request.is_none()).map(|open| open.id.clone()),
        request: request.clone(),
    };
    let session_context = super::session_context::decode(row, &key, idle, presence)?.map(Box::new);
    let transaction_start = presence.transaction.as_ref().and_then(|open| open.began_without_offset.as_deref());
    let mut observation = MssqlActivityPoint {
        session_context,
        waiting_on_lock,
        blocking_status: if presence.waits_unseen {
            ActivityBlockingStatus::Unknown
        } else {
            ActivityBlockingStatus::Known
        },
        key,
        idle,
        scope: presence.scope,
        state: text(row, "state")?,
        database: optional_text(row, "session_database")?,
        statement_maintenance: command
            .as_deref()
            .and_then(culprit_mssql_portable::maintenance_command)
            .map(|kind| StatementMaintenance::Maintenance { kind }),
        command,
        last_request_age_ms: age(row, "last_request_start")?,
        open_transactions: optional_code(row, "open_transaction_count")?,
        elapsed_ms: optional_count(row, "elapsed_ms")?,
        transaction_age_ms: transaction_start.map(|start| age_since(row, start)).transpose()?.flatten(),
        session_counters: counters(row, "session")?,
        request_counters: if request.is_some() { Some(request_counters(row)?) } else { None },
        wait,
        query_hash: optional_text(row, "query_hash")?,
        statement_identity: current_locator.as_ref().and_then(RequestLocator::statement),
        code,
        client: Some(ActivityClient {
            application: optional_text(row, "program_name")?.map(ClientName::from),
            user: optional_text(row, "login_name")?.map(ClientName::from),
            host: optional_text(row, "host_name")?.map(ClientName::from),
        }),
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        previous: None,
    };
    super::blocking::output_context::attach(row, &mut observation)?;
    if !observation.is_valid() {
        return Err(invalid_data().into());
    }
    let previous_locator = if observation.idle && request.is_none() { previous_locator(row)? } else { None };
    let not_asked =
        if presence.moved_on { PayloadUnavailable::SessionMovedOn } else { PayloadUnavailable::NotCollected };
    let has_no_text = !presence.moved_on && request.is_some() && current_locator.is_none();
    Ok(Some(ActivityRecord {
        facts: observation,
        grammar,
        current_sql: NativeStatement::Unavailable(if has_no_text { PayloadUnavailable::Missing } else { not_asked }),
        previous_sql: NativeStatement::Unavailable(not_asked),
        current_locator,
        previous_locator,
        unread: vec![],
    }))
}
fn request_counters(row: &NativeRow) -> Result<ActivityCounters, RowError> {
    let mut counters = counters(row, "request")?;
    counters.page_server_reads = super::page_server_reads::count(row)?;
    Ok(counters)
}
fn request_locator(row: &NativeRow) -> Result<Option<RequestLocator>, RowError> {
    request_locator_with_prefix(row, "")
}
/// A statement that can't be where the server says it is, is missing. The rest of the row still counts.
pub fn request_locator_with_prefix(row: &NativeRow, prefix: &str) -> Result<Option<RequestLocator>, RowError> {
    let Some(handle) = optional_text(row, &format!("{prefix}sql_handle"))? else {
        return Ok(None);
    };
    // Native work can have no SQL at all, even when its request and counters are visible. With -1 SQL Server still names
    // the text, but no statement in it.
    let start = match value(row, &format!("{prefix}statement_start"))? {
        Val::Null => return Ok(None),
        Val::Int(value) if *value >= -1 => *value,
        Val::Int(_) => return Err(out_of_range(&format!("{prefix}statement_start"), ExpectedValue::WholeNumber, true)),
        _ => return Err(invalid_data().into()),
    };
    const MAX_HANDLE_BYTES: usize = 64;
    if handle.is_empty()
        || handle.len() > MAX_HANDLE_BYTES * 2
        || !handle.len().is_multiple_of(2)
        || !handle.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(invalid_data().into());
    }
    let end = match value(row, &format!("{prefix}statement_end"))? {
        Val::Null => return Ok(None),
        Val::Int(value) if *value == -1 || *value >= start => *value,
        Val::Int(_) => return Err(out_of_range(&format!("{prefix}statement_end"), ExpectedValue::WholeNumber, true)),
        _ => return Err(invalid_data().into()),
    };
    Ok(RequestLocator::from_native(
        handle,
        crate::row::narrow::<i32>(start)?,
        crate::row::narrow::<i32>(end)?,
        crate::row::code(row, &format!("{prefix}request_database_id"))?,
    ))
}
fn previous_locator(row: &NativeRow) -> Result<Option<PreviousBatchLocator>> {
    match (optional_text(row, "last_request_start")?, optional_text(row, "last_request_end")?) {
        (Some(start), Some(end)) => {
            Ok(Some(PreviousBatchLocator { start: native_time(&start)?, end: native_time(&end)? }))
        }
        _ => Ok(None),
    }
}
fn owner(row: &NativeRow) -> Result<Option<ActivityWaitOwner>> {
    let id = match value(row, "blocking_session_id")? {
        Val::Null => return Ok(None),
        Val::Int(value) => *value,
        _ => return Err(invalid_data()),
    };
    Ok(match id {
        0 => None,
        id if id > 0 => Some(ActivityWaitOwner::Session {
            id: id.to_string(),
            generation: optional_text(row, "blocker_generation")?
                .map(|value| native_time(&value))
                .transpose()?
                .filter(|value| super::session_context::established_login(value)),
        }),
        -2 => Some(ActivityWaitOwner::Transaction { native_id: id.to_string(), owner: TransactionWaitOwner::Orphaned }),
        -3 => Some(ActivityWaitOwner::Transaction { native_id: id.to_string(), owner: TransactionWaitOwner::Recovery }),
        -4 => Some(ActivityWaitOwner::Unknown { native_id: id.to_string(), reason: UnknownWaitOwner::LatchTransition }),
        -5 => Some(ActivityWaitOwner::Unknown { native_id: id.to_string(), reason: UnknownWaitOwner::UntrackedLatch }),
        _ => Some(ActivityWaitOwner::Unknown { native_id: id.to_string(), reason: UnknownWaitOwner::Other }),
    })
}
