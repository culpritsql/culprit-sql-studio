//! Native request generations and byte-addressed SQL statement identities.
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{
    NativeIdentity,
    identity::{ActivityKey, ActivityScopeBasis},
};
use culprit_protocol::activity::{CodeContent, CodeIdentity, RequestCode};

/// The text of a request, whichever of its statements runs.
fn code(handle: &str, database: u32) -> Option<NativeIdentity> {
    if handle.is_empty()
        || handle.len() > 128
        || !handle.len().is_multiple_of(2)
        || !handle.bytes().all(|v| v.is_ascii_hexdigit())
        || handle.bytes().all(|v| v == b'0')
        || !(1..=i16::MAX as u32).contains(&database)
    {
        return None;
    }
    Some(
        NativeIdentity::new(handle.to_ascii_uppercase())
            .qualified("native_object", "sys.dm_exec_requests.sql_handle")
            .qualified("database_id", database.to_string()),
    )
}

/// The text that a handle stands for. A handle begins with 02 if SQL Server keeps a plan for that text, and with 01 if it
/// doesn't, for example for ALTER TABLE, BEGIN TRANSACTION and EXEC. Zeros stand for no text.
pub fn mssql_text_identity(handle: &str, database: u32) -> Option<CodeIdentity> {
    code(handle, database).map(CodeIdentity::new)
}

/// SQL Server names the text of a request without a statement in it while it compiles a batch for the first time, and
/// after the last statement of a procedure. While a call begins, it gives a handle that begins with 00 or 01, and soon
/// another one. So such a handle can't recognize the request again.
pub fn mssql_request_code_identity(handle: &str, database: u32) -> Option<CodeIdentity> {
    let begins = handle.starts_with("00") || handle.starts_with("01");
    code(handle, database).filter(|_| !begins).map(CodeIdentity::new)
}

/// The bytes of a handle say what it stands for. Microsoft doesn't document them. On SQL Server 2022 they agreed with
/// sys.dm_exec_sql_text wherever both were read, and that function waits for a lock while somebody alters the object.
pub fn mssql_request_code(handle: &str, database: u32) -> Option<RequestCode> {
    let not_read = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let content = match handle.get(..2)? {
        "02" => CodeContent::Batch { text: not_read },
        "03" => module(handle).map_or(CodeContent::Unknown, |object| CodeContent::module(object, None)),
        _ => CodeContent::Unknown,
    };
    Some(RequestCode { identity: mssql_request_code_identity(handle, database)?, content })
}

/// The database and the object ID of the procedure, function or trigger that a handle stands for. Two bytes in, the
/// database takes two bytes and the object four, both with the lowest byte first.
pub fn mssql_module_of_handle(handle: &str) -> Option<(u32, u32)> {
    if !handle.starts_with("03") {
        return None;
    }
    let number = |bytes: std::ops::Range<usize>| {
        bytes.rev().try_fold(0_u32, |number, byte| {
            Some(number << 8 | u32::from(u8::from_str_radix(handle.get(2 * byte..2 * byte + 2)?, 16).ok()?))
        })
    };
    let (database, object) = (number(2..4)?, number(4..8)?);
    (database > 0 && (1..=i32::MAX as u32).contains(&object)).then_some((database, object))
}

fn module(handle: &str) -> Option<NativeIdentity> {
    let (database, object) = mssql_module_of_handle(handle)?;
    let object = NativeIdentity::new(object.to_string()).qualified("native_object", "sys.objects.object_id");
    Some(object.qualified("database_id", database.to_string()))
}

pub fn mssql_request_statement_identity(handle: &str, start: u32, end: i32, database: u32) -> Option<NativeIdentity> {
    if !start.is_multiple_of(2)
        || start > i32::MAX as u32
        || !(end == -1 || end >= 0 && end % 2 == 0 && end as u32 >= start)
    {
        return None;
    }
    Some(
        code(handle, database)?
            .qualified("statement_start_offset", start.to_string())
            .qualified("statement_end_offset", end.to_string()),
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
    let native_time = culprit_model::time::valid_local_time;
    native_id(&actor.session.id, true)
        && native_id(&request.id, false)
        && native_time(&actor.session.generation)
        && native_time(&request.generation)
        && actor.transaction.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content(handle: &str) -> CodeContent {
        mssql_request_code(handle, 7).unwrap().content
    }

    /// Database 258 and object 16909060, both with the lowest byte first.
    #[test]
    fn the_handle_of_a_module_names_its_database_and_object() {
        let CodeContent::Module { object, name: None } = content("03000201040302010000") else { panic!() };
        assert_eq!((object.id.as_str(), object.qualifiers["database_id"].as_str()), ("16909060", "258"));
        let largest = content("0300FF7FFFFFFF7F");
        assert!(matches!(&largest, CodeContent::Module { object, .. } if object.id == "2147483647"), "{largest:?}");
        for unreadable in ["03", "03000201", "030002010403", "0300000004030201", "0300020100000000", "0300020104030280"]
        {
            assert_eq!(content(unreadable), CodeContent::Unknown, "{unreadable}");
        }
    }

    #[test]
    fn only_the_first_byte_of_a_handle_says_what_it_stands_for() {
        let not_read = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        assert_eq!(content("02000201040302010000"), CodeContent::Batch { text: not_read });
        assert_eq!(content("04000201040302010000"), CodeContent::Unknown);
        for begins in ["00000201040302010000", "01000201040302010000"] {
            assert!(mssql_request_code(begins, 7).is_none(), "the request gets another handle");
        }
    }
}
