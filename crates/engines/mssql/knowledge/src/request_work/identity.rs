//! Native request generations and byte-addressed SQL statement identities.
use crate::activity::waits::COMPILATION_ADMISSION_WAIT;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{
    NativeIdentity,
    identity::{ActivityKey, ActivityScopeBasis},
};
use culprit_mssql_portable::Handle;
use culprit_protocol::activity::{CodeContent, CodeIdentity, CodePhase, NameLookup, RequestCode};
use std::fmt::Display;

/// The column with the handle of the text that a request runs.
const REQUEST_TEXT: &str = "sys.dm_exec_requests.sql_handle";

/// The text of a request, whichever of its statements runs.
fn code(handle: &Handle, database: u32) -> Option<NativeIdentity> {
    (handle.names_an_entry() && handle.is_bare() && (1..=i16::MAX as u32).contains(&database))
        .then(|| handle.identity(REQUEST_TEXT).qualified("database_id", database.to_string()))
}

/// The text that a handle stands for. A handle begins with 02 if SQL Server keeps a plan for that text, and with 01 if it
/// doesn't, for example for ALTER TABLE, BEGIN TRANSACTION and EXEC. Zeros stand for no text.
pub fn mssql_text_identity(handle: &str, database: u32) -> Option<CodeIdentity> {
    code(&handle.into(), database).map(CodeIdentity::new)
}

/// While a call begins, SQL Server gives a handle that begins with 00 or 01, and soon another one.
pub(super) fn begins(handle: &str) -> bool {
    handle.starts_with("00") || handle.starts_with("01")
}

/// SQL Server names the text of a request without a statement in it while it compiles a batch for the first time, and
/// after the last statement of a procedure. While a call begins, it gives a handle that begins with 00 or 01, and soon
/// another one. So such a handle can't recognize the request again.
pub fn mssql_request_code_identity(handle: &str, database: u32) -> Option<CodeIdentity> {
    code(&handle.into(), database).filter(|_| !begins(handle)).map(CodeIdentity::new)
}

/// The bytes of a handle say what it stands for. Microsoft doesn't document them. On SQL Server 2022 they agreed with
/// sys.dm_exec_sql_text wherever both were read, and that function waits for a lock while somebody alters the object.
pub fn mssql_request_code(handle: &str, database: u32) -> Option<RequestCode> {
    let not_read = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let content = match handle.get(..2)? {
        "02" => CodeContent::Batch { text: not_read },
        "03" => module(handle).map_or(CodeContent::Unknown, |object| mssql_module(object, None)),
        _ => CodeContent::Unknown,
    };
    let phase = CodePhase::Unknown;
    Some(RequestCode { identity: mssql_request_code_identity(handle, database)?, content, phase })
}

/// The procedure, function or trigger that a statement belongs to. `None` for a statement of a batch.
pub fn mssql_module_around(handle: &str, database: u32, name: Option<String>) -> Option<RequestCode> {
    let RequestCode { identity, content, .. } = mssql_request_code(handle, database)?;
    let CodeContent::Module { object, .. } = content else { return None };
    Some(RequestCode { identity, content: mssql_module(object, name), phase: CodePhase::Running })
}

/// Why the request named no statement of its code, as far as its command and its wait say it.
pub fn mssql_code_phase(code: &RequestCode, command: Option<&str>, wait: Option<&str>) -> CodePhase {
    if wait == Some(COMPILATION_ADMISSION_WAIT) {
        return CodePhase::Compiling;
    }
    // What a request ran showed its statements before in every measured row like these: a procedure that awaits its next
    // command, and a text sent with its parameters (its handle begins with 04) that still waits for a page. A batch can
    // await a command before its first statement too.
    let ended = match command {
        Some("AWAITING COMMAND") => matches!(code.content, CodeContent::Module { .. }),
        Some("EXECUTE") => {
            code.identity.for_the_server().is_some_and(|handle| handle.starts_with("04"))
                && wait.is_some_and(|wait| wait.starts_with("PAGELATCH_"))
        }
        _ => false,
    };
    if ended { CodePhase::Ended } else { CodePhase::Unknown }
}

pub fn mssql_module(object: NativeIdentity, name: Option<String>) -> CodeContent {
    let database = object.qualifiers.get("database_id");
    let lookup = database.map(|database| object_lookup(&object.id, database));
    CodeContent::module(object, name, lookup)
}

/// SQL Server shows the name of an object only to a login that may see its definition. To another one it shows nothing.
pub fn name_lookup(command: String) -> NameLookup {
    NameLookup { command, permission: "VIEW DEFINITION".into() }
}

/// For an object of the database that the reader is connected to.
pub(crate) fn own_object_lookup(object: impl Display) -> NameLookup {
    name_lookup(format!("SELECT OBJECT_NAME({object})"))
}

pub fn object_lookup(object: impl Display, database: impl Display) -> NameLookup {
    name_lookup(format!("SELECT OBJECT_NAME({object}, {database})"))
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

pub(super) fn module(handle: &str) -> Option<NativeIdentity> {
    let (database, object) = mssql_module_of_handle(handle)?;
    let object = NativeIdentity::new(object.to_string()).qualified("native_object", "sys.objects.object_id");
    Some(object.qualified("database_id", database.to_string()))
}

pub fn mssql_request_statement_identity(handle: &str, start: u32, end: i32, database: u32) -> Option<NativeIdentity> {
    statement(&handle.into(), start, end, database)
}

fn statement(handle: &Handle, start: u32, end: i32, database: u32) -> Option<NativeIdentity> {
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

/// The text, and the place of the statement in it. A copy that somebody shared can have withheld the handle of the text.
/// Then it still says which rows are about the same statement, and nobody can ask a server for it.
pub struct StatementLocator {
    pub handle: Handle,
    pub start: u32,
    pub end: i32,
    pub database: u32,
}

pub fn decode_statement_identity(identity: &NativeIdentity) -> Option<StatementLocator> {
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
    // The identity of a batch that shows its handle to every reader is refused here.
    let handle = Handle::of(identity, REQUEST_TEXT)?;
    let made = statement(&handle, start, end, database)?;
    // What a text is, only the identity says: a handle that a copy withheld doesn't.
    let made = NativeIdentity { id: identity.id.clone(), ..made };
    (made == *identity).then_some(StatementLocator { handle, start, end, database })
}

pub fn matches_identity(actor: &ActivityKey, scope: ActivityScopeBasis, statement: &NativeIdentity) -> bool {
    works_there(scope) && names_a_statement(actor, statement)
}

/// Whether the request itself works where the poll looked. That only its session came from there isn't enough.
pub(crate) fn works_there(scope: ActivityScopeBasis) -> bool {
    matches!(scope, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::InstanceMember)
}

pub(crate) fn names_a_statement(actor: &ActivityKey, statement: &NativeIdentity) -> bool {
    actor_is_valid(actor) && decode_statement_identity(statement).is_some()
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
        let CodeContent::Module { object, name: None, lookup } = content("03000201040302010000") else { panic!() };
        assert_eq!((object.id.as_str(), object.qualifiers["database_id"].as_str()), ("16909060", "258"));
        let how =
            NameLookup { command: "SELECT OBJECT_NAME(16909060, 258)".into(), permission: "VIEW DEFINITION".into() };
        assert_eq!(lookup, Some(how));
        let largest = content("0300FF7FFFFFFF7F");
        assert!(matches!(&largest, CodeContent::Module { object, .. } if object.id == "2147483647"), "{largest:?}");
        for unreadable in ["03", "03000201", "030002010403", "0300000004030201", "0300020100000000", "0300020104030280"]
        {
            assert_eq!(content(unreadable), CodeContent::Unknown, "{unreadable}");
        }
    }

    /// Without a statement the wait and the command say what the request was doing. Nothing else is guessed.
    #[test]
    fn only_the_wait_and_the_command_say_why_a_request_has_no_statement() {
        let queue = COMPILATION_ADMISSION_WAIT;
        for (wait, command, handle, expected) in [
            (Some(queue), Some("SELECT"), "02AB", CodePhase::Compiling),
            (Some(queue), Some("AWAITING COMMAND"), "0300070010270000AB", CodePhase::Compiling),
            (Some("PAGELATCH_EX"), Some("AWAITING COMMAND"), "0300070010270000AB", CodePhase::Ended),
            (None, Some("AWAITING COMMAND"), "0300070010270000AB", CodePhase::Ended),
            (Some("PAGELATCH_EX"), Some("AWAITING COMMAND"), "02AB", CodePhase::Unknown),
            (Some("PAGELATCH_EX"), Some("EXECUTE"), "04AB", CodePhase::Ended),
            (Some("PAGELATCH_EX"), Some("EXECUTE"), "02AB", CodePhase::Unknown),
            (Some("LCK_M_X"), Some("EXECUTE"), "04AB", CodePhase::Unknown),
            (None, Some("EXECUTE"), "04AB", CodePhase::Unknown),
            (Some("PAGELATCH_EX"), Some("SELECT"), "04AB", CodePhase::Unknown),
            (Some("LCK_M_SCH_S"), Some("SELECT"), "02AB", CodePhase::Unknown),
            (None, None, "0300070010270000AB", CodePhase::Unknown),
        ] {
            let code = mssql_request_code(handle, 7).unwrap();
            assert_eq!(mssql_code_phase(&code, command, wait), expected, "{wait:?} {command:?} {handle}");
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

    #[test]
    fn a_statement_belongs_to_a_request_that_works_where_the_poll_looked() {
        let seen = crate::test_support::page_waits::identified_request().original;
        let (actor, statement) = (seen.key, seen.statement_identity.unwrap());
        for (scope, belongs) in [
            (ActivityScopeBasis::RequestDatabase, true),
            (ActivityScopeBasis::InstanceMember, true),
            (ActivityScopeBasis::SessionDatabase, false),
            (ActivityScopeBasis::OtherDatabase, false),
        ] {
            assert_eq!(matches_identity(&actor, scope, &statement), belongs, "{scope:?}");
        }
        let nothing_runs = ActivityKey { request: None, ..actor.clone() };
        assert!(!names_a_statement(&nothing_runs, &statement));
        assert!(!names_a_statement(&actor, &NativeIdentity::new("no handle")));
    }
}
