//! Native facts are decoded once. Unredacted statement text stays private until a consumer projects it.
use super::{ActivityRecord, NativeStatement, PreviousBatchLocator, RequestLocator, resources};
use crate::activity::MssqlActivityPoint;
use crate::row::{NativeRow, Val};
use crate::row::{RowError, boolean, integer, invalid_data, optional_count, optional_counter, optional_text, text};
use crate::sql_time::native_time;
use culprit_model::plan::{ActivityClient, DefinitionPayload, PayloadUnavailable};
use culprit_model::{ActivityKey, ActivityScopeBasis, ClientName, Engine, NativeActivityIdentity, Result};
use culprit_protocol::activity::{ActivityCounters, ActivityWait, CodeContent};
use culprit_protocol::{ActivityBlockingStatus, ActivityWaitOwner, TransactionWaitOwner, UnknownWaitOwner};

pub use crate::activity::reads::fields::{age, value};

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
    record_using(row, &culprit_mssql_portable::GRAMMAR)
}

pub fn record_in(row: &NativeRow, engine: Engine) -> Result<Option<ActivityRecord>, RowError> {
    record_using(row, engine.grammar())
}
fn record_using(
    row: &NativeRow,
    grammar: &'static culprit_model::dialect::GrammarProfile,
) -> Result<Option<ActivityRecord>, RowError> {
    let Some(session) = optional_counter(row, "session_id")? else {
        return Ok(None);
    };
    let request = optional_counter(row, "request_id")?
        .map(|id| {
            Ok::<_, culprit_model::Error>(NativeActivityIdentity {
                id,
                generation: generation(row, "request_generation")?,
            })
        })
        .transpose()?;
    let no_current_request = boolean(row, "no_current_request")?;
    // DMV reads are not atomic: a request observed in the join can end before the separate absence probe.
    // Preserve that positive observation; the SQL enrichment guard will refuse a statement that has ended.
    let idle = request.is_none() && no_current_request;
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
    let key = ActivityKey {
        session: NativeActivityIdentity { id: session, generation: generation(row, "session_generation")? },
        transaction: if request.is_none() { optional_counter(row, "transaction_id")? } else { None },
        request: request.clone(),
    };
    let session_context = super::session_context::decode(row, &key, idle, no_current_request)?.map(Box::new);
    let mut observation = MssqlActivityPoint {
        session_context,
        waiting_on_lock,
        blocking_status: ActivityBlockingStatus::Known,
        key,
        idle,
        scope: match integer(row, "scope_basis")? {
            1 => ActivityScopeBasis::RequestDatabase,
            2 => ActivityScopeBasis::TransactionDatabase,
            3 => ActivityScopeBasis::SessionDatabase,
            4 => ActivityScopeBasis::BlockingReference,
            5 => ActivityScopeBasis::OtherDatabase,
            6 => ActivityScopeBasis::InstanceMember,
            _ => return Err(invalid_data().into()),
        },
        state: text(row, "state")?,
        database: optional_text(row, "session_database")?,
        command: optional_text(row, "command")?,
        last_request_age_ms: age(row, "last_request_start")?,
        open_transactions: optional_counter(row, "open_transaction_count")?
            .map(|value| value.parse::<u32>().map_err(|_| invalid_data()))
            .transpose()?,
        elapsed_ms: optional_count(row, "elapsed_ms")?,
        transaction_age_ms: age(row, "transaction_start")?,
        session_counters: counters(row, "session")?,
        request_counters: if request.is_some() { Some(request_counters(row)?) } else { None },
        wait,
        query_hash: optional_text(row, "query_hash")?,
        statement_identity: current_locator.as_ref().and_then(RequestLocator::statement),
        code: current_locator.as_ref().and_then(RequestLocator::code),
        client: Some(ActivityClient {
            application: optional_text(row, "program_name")?.map(ClientName::from),
            user: optional_text(row, "login_name")?.map(ClientName::from),
            host: optional_text(row, "host_name")?.map(ClientName::from),
        }),
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        previous: None,
        statement_maintenance: None,
    };
    super::blocking::output_context::attach(row, &mut observation)?;
    if !observation.is_valid() {
        return Err(invalid_data().into());
    }
    let previous_locator = if observation.idle && request.is_none() { previous_locator(row)? } else { None };
    Ok(Some(ActivityRecord {
        facts: observation,
        grammar,
        current_sql: NativeStatement::Unavailable(if request.is_none() || current_locator.is_some() {
            PayloadUnavailable::NotCollected
        } else {
            PayloadUnavailable::Missing
        }),
        previous_sql: NativeStatement::Unavailable(PayloadUnavailable::NotCollected),
        current_locator,
        previous_locator,
    }))
}
fn request_counters(row: &NativeRow) -> Result<ActivityCounters, RowError> {
    let mut counters = counters(row, "request")?;
    counters.page_server_reads = super::page_server_reads::count(row)?;
    Ok(counters)
}
fn request_locator(row: &NativeRow) -> Result<Option<RequestLocator>> {
    request_locator_with_prefix(row, "")
}
pub fn request_locator_with_prefix(row: &NativeRow, prefix: &str) -> Result<Option<RequestLocator>> {
    let Some(handle) = optional_text(row, &format!("{prefix}sql_handle"))? else {
        return Ok(None);
    };
    // Native work can have no SQL at all, even when its request and counters are visible. With -1 SQL Server still names
    // the text, but no statement in it.
    let start = match value(row, &format!("{prefix}statement_start"))? {
        Val::Null => return Ok(None),
        Val::Int(value) if *value >= -1 => *value,
        _ => return Err(invalid_data()),
    };
    const MAX_HANDLE_BYTES: usize = 64;
    if handle.is_empty()
        || handle.len() > MAX_HANDLE_BYTES * 2
        || !handle.len().is_multiple_of(2)
        || !handle.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(invalid_data());
    }
    let end = match value(row, &format!("{prefix}statement_end"))? {
        Val::Null => return Ok(None),
        Val::Int(value) if *value == -1 || *value >= start => *value,
        _ => return Err(invalid_data()),
    };
    Ok(RequestLocator::from_native(
        handle,
        crate::row::narrow::<i32>(start)?,
        crate::row::narrow::<i32>(end)?,
        crate::row::narrow(integer(row, &format!("{prefix}request_database_id"))?)?,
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
pub fn detail_key(row: &NativeRow, previous: bool) -> Result<(String, Option<String>)> {
    Ok((
        integer(row, "session_id")?.to_string(),
        if previous { None } else { Some(integer(row, "request_id")?.to_string()) },
    ))
}
/// The name of the procedure or other module that a request without a current statement ran.
pub fn module_name(row: &NativeRow, record: &ActivityRecord) -> Result<Option<String>> {
    match record.facts.code.as_ref().map(|code| &code.content) {
        Some(CodeContent::Module { .. }) if boolean(row, "matched")? => optional_text(row, "module_name"),
        _ => Ok(None),
    }
}
pub fn statement(row: &NativeRow, record: &ActivityRecord, cap: u32, previous: bool) -> Result<NativeStatement> {
    if integer(row, "session_id")?.to_string() != record.facts.key.session.id
        || generation(row, "session_generation")? != record.facts.key.session.generation
    {
        return Err(invalid_data());
    }
    if !previous {
        let request = record.facts.key.request.as_ref().ok_or_else(invalid_data)?;
        if integer(row, "request_id")?.to_string() != request.id
            || generation(row, "request_generation")? != request.generation
        {
            return Err(invalid_data());
        }
    }
    if !boolean(row, "matched")? {
        return Ok(NativeStatement::Unavailable(PayloadUnavailable::Missing));
    }
    let bytes = optional_counter(row, "source_bytes")?
        .map(|value| value.parse::<u64>().map_err(|_| invalid_data()))
        .transpose()?;
    let encrypted = match value(row, "encrypted")? {
        Val::Null => false,
        Val::Bool(value) => *value,
        Val::Int(0) => false,
        Val::Int(1) => true,
        _ => return Err(invalid_data()),
    };
    Ok(if encrypted {
        NativeStatement::Unavailable(PayloadUnavailable::Encrypted)
    } else if bytes.is_some_and(|bytes| bytes > u64::from(cap)) {
        NativeStatement::Unavailable(PayloadUnavailable::Oversized)
    } else if let Some(payload) = optional_text(row, "payload")? {
        if bytes != Some((payload.encode_utf16().count() as u64) * 2) {
            return Err(invalid_data());
        }
        NativeStatement::Available(payload)
    } else {
        NativeStatement::Unavailable(PayloadUnavailable::Missing)
    })
}
