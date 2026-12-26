//! Only the ordinary census requests these native session facts. Focused request projections stay unchanged.
use super::fields::{age, value};
use crate::activity::session_context::{
    MssqlRequestExecution, MssqlSessionContext, MssqlSessionTimeTokens, MssqlSessionTransaction,
};
use crate::row::{
    NativeRow, RowError, integer, invalid_data, optional_boolean, optional_count, optional_counter,
    optional_signed_integer, optional_text, text,
};
use crate::sql_time::native_time;
use culprit_model::identity::SessionLifecycle;
use culprit_model::{ActivityKey, ClientName, Counter, Result};
use culprit_protocol::activity::ActivitySessionContext;

/// Fixed native establishment policy for held request inspection and administrative preflight/final guards.
/// Each query uses the native sessions alias `s`; NULL cannot become a positive establishment verdict.
pub const ESTABLISHED_SESSION_SQL: &str = "s.login_time IS NOT NULL \
 AND CONVERT(date,s.login_time)<>CONVERT(date,'19000101',112) \
 AND LOWER(s.status) NOT IN(N'dormant',N'preconnect')";

const COLUMNS: &str = "1 AS session_context_collected,s.database_id AS session_database_id,\
 CASE WHEN s.database_id>0 THEN DB_NAME(s.database_id) END AS session_database_name,s.status AS native_session_state,\
 s.client_interface_name,s.host_process_id,s.client_version,s.total_elapsed_time AS session_elapsed_ms,\
 CONVERT(varchar(36),r.connection_id) AS request_connection_id,\
 r.transaction_id AS request_transaction_id,r.nest_level AS request_nest_level,\
 CONVERT(varchar(16),r.query_plan_hash,2) AS request_plan_hash,\
 r.granted_query_memory AS request_reserved_pages,\
 tx.is_user_transaction AS transaction_opened_by_user,tx.log_bytes AS transaction_log_bytes";
/// What Query Store calls a running statement. SQL Server 2012 doesn't have these columns.
const STATEMENT_NAMES: &str = "CONVERT(varchar(128),r.statement_sql_handle,2) AS request_statement_handle,\
 r.statement_context_id AS request_statement_context";
const NO_STATEMENT_NAMES: &str = "CAST(NULL AS varchar(128)) AS request_statement_handle,\
 CAST(NULL AS bigint) AS request_statement_context";
const STATEMENT_NAMES_MIN_MAJOR: u32 = 12;

pub fn has_statement_names(major: u32) -> bool {
    major >= STATEMENT_NAMES_MIN_MAJOR
}

pub fn columns(statement_names: bool) -> String {
    format!("{COLUMNS},{}", if statement_names { STATEMENT_NAMES } else { NO_STATEMENT_NAMES })
}

pub fn decode(
    row: &NativeRow,
    key: &ActivityKey,
    idle: bool,
    no_current_request: bool,
) -> Result<Option<ActivitySessionContext<MssqlSessionContext>>, RowError> {
    if value(row, "session_context_collected").is_err() {
        return Ok(None);
    }
    if integer(row, "session_context_collected")? != 1 {
        return Err(invalid_data().into());
    }
    let native_state = text(row, "native_session_state")?;
    let lifecycle = MssqlSessionContext::lifecycle_from_native_state(&native_state);
    let established = MssqlSessionContext::login_is_established(&key.session.generation, lifecycle);
    let context = ActivitySessionContext {
        lifecycle,
        login_age_ms: if established { age(row, "session_generation")? } else { None },
        last_request_end_age_ms: age(row, "last_request_end")?,
        client_library: optional_text(row, "client_interface_name")?.map(ClientName::from),
        client_process_id: optional_signed_integer(row, "host_process_id")?.map(|native| native.to_string()),
        native: Some(Box::new(MssqlSessionContext {
            native_state,
            login_established: established,
            tds_protocol_version: optional_signed_integer(row, "client_version")?.map(|native| native.to_string()),
            elapsed_ms: optional_signed_integer(row, "session_elapsed_ms")?.map(|native| native.to_string()),
            session_database_id: optional_counter(row, "session_database_id")?,
            session_database_name: optional_text(row, "session_database_name")?,
            request_database_id: optional_counter(row, "request_database_id")?,
            has_current_request: key.request.is_some() || !no_current_request,
            request_connection_id: optional_text(row, "request_connection_id")?,
            idle_connection: super::idle_connections::decode(row, idle && established && key.request.is_none())?,
            request: key.request.is_some().then(|| request(row)).transpose()?,
            transaction: transaction(row)?,
            times: MssqlSessionTimeTokens {
                login_without_offset: key.session.generation.clone(),
                last_request_start_without_offset: optional_text(row, "last_request_start")?
                    .map(|v| native_time(&v))
                    .transpose()?,
                last_request_end_without_offset: optional_text(row, "last_request_end")?
                    .map(|v| native_time(&v))
                    .transpose()?,
            },
        })),
    };
    if !context.is_valid_for(key, idle) {
        return Err(invalid_data().into());
    }
    Ok(Some(context))
}

/// SQL Server counts this memory in pages of 8 KB.
const PAGE_BYTES: u64 = 8_192;

fn request(row: &NativeRow) -> Result<MssqlRequestExecution, RowError> {
    let reserved_pages = optional_count(row, "request_reserved_pages")?;
    Ok(MssqlRequestExecution {
        transaction_id: optional_counter(row, "request_transaction_id")?,
        nest_level: optional_counter(row, "request_nest_level")?,
        statement_handle: optional_text(row, "request_statement_handle")?,
        statement_context: optional_counter(row, "request_statement_context")?,
        plan_hash: optional_text(row, "request_plan_hash")?,
        reserved_memory_bytes: reserved_pages.map(|pages| Counter::new(pages.get().saturating_mul(PAGE_BYTES))),
    })
}

fn transaction(row: &NativeRow) -> Result<Option<MssqlSessionTransaction>, RowError> {
    let Some(id) = optional_counter(row, "transaction_id")? else {
        return Ok(None);
    };
    Ok(Some(MssqlSessionTransaction {
        id,
        began_without_offset: optional_text(row, "transaction_start")?.map(|value| native_time(&value)).transpose()?,
        opened_by_user: optional_boolean(row, "transaction_opened_by_user")?,
        log_bytes: optional_count(row, "transaction_log_bytes")?,
    }))
}

pub fn established_login(native: &str) -> bool {
    MssqlSessionContext::login_is_established(native, SessionLifecycle::Unknown)
}
