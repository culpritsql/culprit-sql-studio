//! What the time of a request belongs to. SQL Server measures a request as a whole, but names only the code and the
//! statement that run at that moment.
use super::identity::{begins, decode_statement_identity, module};
use culprit_model::request_code::CodeIdentity;
use culprit_protocol::activity::{RequestWork, RunKey, RunningRequest};

/// `level` is 0 for a statement of the batch itself, 1 for one in a procedure that the client called, and more inside a
/// nested call. There, neither `sys.dm_exec_requests` nor `sys.dm_exec_connections` names the outer procedure, as
/// measured on SQL Server 2022, so nobody knows how long that one usually takes.
pub(crate) fn run_key(level: u32, request: RunningRequest<'_>) -> Option<RunKey> {
    let (handle, database, is_whole_text) = match request.work {
        RequestWork::Statement(statement) => {
            let at = decode_statement_identity(statement)?;
            (at.handle, at.database, at.start == 0 && at.end == -1)
        }
        RequestWork::Code(code) => (code.handle(), code.qualifier("database_id")?.parse().ok()?, false),
        RequestWork::Unnamed => return None,
    };
    if let Some(module) = module(handle) {
        return (level <= 1).then(|| RunKey::Code { id: CodeIdentity::new(module) });
    }
    // A text inside a call is one that a procedure or sp_executesql put together.
    if level > 0 || begins(handle) {
        return None;
    }
    let statement = RunKey::of_statement(request.query_hash.filter(|_| is_whole_text));
    statement.or_else(|| super::mssql_request_code_identity(handle, database).map(|id| RunKey::Code { id }))
}

#[cfg(test)]
mod tests {
    use super::{super::mssql_request_statement_identity, *};

    const BATCH: &str = "020000009A52B60E1BD8E5E4E0C9E0E7B1C2F0A1B2C3D4E50000000000000000000000000000000000000000";
    /// Object 293 of database 5.
    const PROCEDURE: &str = "0300050025010000839C2A0000000000";
    const BEGINS: &str = "010005009A52B60E";

    fn key(level: u32, handle: &str, start: u32, end: i32) -> Option<RunKey> {
        let statement = mssql_request_statement_identity(handle, start, end, 5).unwrap();
        run_key(level, RunningRequest { work: RequestWork::Statement(&statement), query_hash: Some("A1B2") })
    }

    fn code(handle: &str) -> Option<RunKey> {
        super::super::mssql_request_code_identity(handle, 5).map(|id| RunKey::Code { id })
    }

    #[test]
    fn the_time_belongs_to_a_statement_only_if_it_is_the_whole_text() {
        assert_eq!(key(0, BATCH, 0, -1), Some(RunKey::Statement { hash: "A1B2".into() }));
        assert!(code(BATCH).is_some());
        for (start, end) in [(0, 80), (80, 160), (160, -1)] {
            assert_eq!(key(0, BATCH, start, end), code(BATCH), "{start} to {end}");
        }
        assert_eq!(key(0, BEGINS, 0, 80), None, "this handle is another one in a moment");
    }

    #[test]
    fn every_statement_of_a_procedure_has_the_key_of_the_procedure() {
        let first = key(1, PROCEDURE, 0, 80);
        let Some(RunKey::Code { id }) = &first else { panic!("{first:?}") };
        assert_eq!((id.handle(), id.qualifier("database_id")), ("293", Some("5")));
        assert_eq!(first, key(1, PROCEDURE, 80, -1));
        // Its plan is another one after it was altered, and then so is the end of the handle.
        assert_eq!(first, key(1, "03000500250100000000FF0000000000", 0, 80));
    }

    #[test]
    fn nobody_knows_who_called_a_nested_procedure_or_a_text_inside_a_call() {
        assert_eq!(key(2, PROCEDURE, 0, 80), None);
        assert_eq!(key(1, BATCH, 0, -1), None);
    }

    #[test]
    fn a_request_without_a_current_statement_has_the_key_of_its_code() {
        let identity = super::super::mssql_request_code_identity(PROCEDURE, 5).unwrap();
        let request = RunningRequest { work: RequestWork::Code(&identity), query_hash: None };
        assert_eq!(run_key(1, request), key(1, PROCEDURE, 0, 80));
        assert_eq!(run_key(1, RunningRequest { work: RequestWork::Unnamed, ..request }), None);
    }
}
