//! Native request generations and byte-addressed SQL statement identities.
use culprit_model::{
    NativeIdentity,
    identity::{ActivityKey, ActivityScopeBasis},
};

pub fn mssql_request_statement_identity(handle: &str, start: u32, end: i32, database: u32) -> Option<NativeIdentity> {
    if handle.is_empty()
        || handle.len() > 128
        || !handle.len().is_multiple_of(2)
        || !handle.bytes().all(|v| v.is_ascii_hexdigit())
        || handle.bytes().all(|v| v == b'0')
        || !start.is_multiple_of(2)
        || start > i32::MAX as u32
        || !(end == -1 || end >= 0 && end % 2 == 0 && end as u32 >= start)
        || !(1..=i16::MAX as u32).contains(&database)
    {
        return None;
    }
    Some(
        NativeIdentity::new(handle.to_ascii_uppercase())
            .qualified("native_object", "sys.dm_exec_requests.sql_handle")
            .qualified("statement_start_offset", start.to_string())
            .qualified("statement_end_offset", end.to_string())
            .qualified("database_id", database.to_string()),
    )
}
pub struct StatementLocator<'a> {
    pub handle: &'a str,
    pub start: u32,
    pub end: i32,
    pub database: u32,
}

pub fn decode_statement_identity(identity: &NativeIdentity) -> Option<StatementLocator<'_>> {
    if !identity.is_valid() || identity.qualifiers.len() != 4 {
        return None;
    }
    let number = |key: &str| identity.qualifiers.get(key)?.parse::<i64>().ok();
    let (Some(start), Some(end), Some(database)) =
        (number("statement_start_offset"), number("statement_end_offset"), number("database_id"))
    else {
        return None;
    };
    let (Ok(start), Ok(end), Ok(database)) = (u32::try_from(start), i32::try_from(end), u32::try_from(database)) else {
        return None;
    };
    let canonical = mssql_request_statement_identity(&identity.id, start, end, database)?;
    (canonical.qualifiers == identity.qualifiers).then_some(StatementLocator {
        handle: &identity.id,
        start,
        end,
        database,
    })
}
pub fn matches_identity(actor: &ActivityKey, scope: ActivityScopeBasis, statement: &NativeIdentity) -> bool {
    scope == ActivityScopeBasis::RequestDatabase
        && actor_is_valid(actor)
        && decode_statement_identity(statement).is_some()
}

fn actor_is_valid(actor: &ActivityKey) -> bool {
    let Some(request) = &actor.request else { return false };
    let native_id = |v: &str, session: bool| {
        v.parse::<u32>()
            .is_ok_and(|n| n.to_string() == v && n <= i32::MAX as u32 && (!session || n > 0 && n <= i16::MAX as u32))
    };
    let native_time = |v: &str| chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%dT%H:%M:%S%.f").is_ok();
    native_id(&actor.session.id, true)
        && native_id(&request.id, false)
        && native_time(&actor.session.generation)
        && native_time(&request.generation)
        && actor.transaction.is_none()
}
