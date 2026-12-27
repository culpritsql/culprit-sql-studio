//! What the time of a request belongs to. SQL Server measures a request as a whole, but names only the code and the
//! statement that run at that moment.
use super::identity::{begins, decode_statement_identity, module, mssql_request_code_identity};
use culprit_model::request_code::CodeIdentity;
use culprit_protocol::activity::{RequestWork, RunKey, RunningPart, RunningRequest};

/// The whole of a request first, if the server names it, and then the part that recognizes the request together with its
/// login and program.
///
/// `level` is 0 for a statement of the batch itself, 1 for one in a procedure that the client called, and more inside a
/// nested call. There, neither `sys.dm_exec_requests` nor `sys.dm_exec_connections` names the outer procedure, as
/// measured on SQL Server 2022, so only the inner one is known.
pub(crate) fn run_keys(level: u32, request: RunningRequest<'_>) -> Vec<RunKey> {
    let (handle, place) = match request.work {
        RequestWork::Statement(statement) => {
            let place = decode_statement_identity(statement);
            (statement.for_the_server(), place.map(|at| (at.database, at.start == 0 && at.end == -1)))
        }
        RequestWork::Code(code) => {
            let database = code.qualifier("database_id").and_then(|database| database.parse().ok());
            (code.for_the_server(), database.map(|database| (database, false)))
        }
        RequestWork::Unnamed => return vec![],
    };
    // In a copy that withheld the handle, nothing recognizes the request in another read.
    let known = handle.filter(|handle| !begins(handle)).zip(place);
    let Some((handle, (database, is_whole_text))) = known else { return vec![] };
    if let Some(module) = module(handle).map(CodeIdentity::new) {
        return match level {
            0 | 1 => vec![RunKey::Code { id: module }],
            _ => RunKey::of_part(request.client, RunningPart::Procedure(&module)).into_iter().collect(),
        };
    }
    let whole = || {
        let statement = RunKey::of_statement(request.query_hash.filter(|_| is_whole_text));
        statement.or_else(|| mssql_request_code_identity(handle, database).map(|id| RunKey::Code { id }))
    };
    // A text inside a call is one that a procedure or sp_executesql put together. The text of a batch can have another
    // date each time. The hash of a statement ignores its values.
    let has_hash = !is_whole_text || level > 0;
    let hash = request.query_hash.filter(|hash| has_hash && RunKey::of_statement(Some(hash)).is_some());
    let part = hash.and_then(|hash| RunKey::of_part(request.client, RunningPart::Statement(hash)));
    (level == 0).then(whole).flatten().into_iter().chain(part).collect()
}

#[cfg(test)]
mod tests {
    use super::{super::mssql_request_statement_identity, *};
    use culprit_model::plan::ActivityClient;

    const BATCH: &str = "020000009A52B60E1BD8E5E4E0C9E0E7B1C2F0A1B2C3D4E50000000000000000000000000000000000000000";
    /// Object 293 of database 5.
    const PROCEDURE: &str = "0300050025010000839C2A0000000000";
    const BEGINS: &str = "010005009A52B60E";

    fn job() -> ActivityClient {
        ActivityClient { application: Some("jobs".into()), user: Some("loader".into()), host: None }
    }

    fn keys(level: u32, handle: &str, start: u32, end: i32) -> Vec<RunKey> {
        let statement = mssql_request_statement_identity(handle, start, end, 5).unwrap();
        let client = job();
        let work = RequestWork::Statement(&statement);
        run_keys(level, RunningRequest { work, query_hash: Some("A1B2"), client: Some(&client) })
    }

    fn code(handle: &str) -> RunKey {
        RunKey::Code { id: mssql_request_code_identity(handle, 5).unwrap() }
    }

    fn part(part: RunningPart<'_>) -> RunKey {
        RunKey::of_part(Some(&job()), part).unwrap()
    }

    #[test]
    fn the_time_belongs_to_a_statement_only_if_it_is_the_whole_text() {
        assert_eq!(keys(0, BATCH, 0, -1), [RunKey::Statement { hash: "A1B2".into() }]);
        for (start, end) in [(0, 80), (80, 160), (160, -1)] {
            let both = [code(BATCH), part(RunningPart::Statement("A1B2"))];
            assert_eq!(keys(0, BATCH, start, end), both, "{start} to {end}");
        }
        assert_eq!(keys(0, BEGINS, 0, 80), [], "this handle is another one in a moment");
    }

    #[test]
    fn every_statement_of_a_procedure_has_the_key_of_the_procedure() {
        let first = keys(1, PROCEDURE, 0, 80);
        let [RunKey::Code { id }] = first.as_slice() else { panic!("{first:?}") };
        assert_eq!((id.for_the_server(), id.qualifier("database_id")), (Some("293"), Some("5")));
        assert_eq!(first, keys(1, PROCEDURE, 80, -1));
        // Its plan is another one after it was altered, and then so is the end of the handle.
        assert_eq!(first, keys(1, "03000500250100000000FF0000000000", 0, 80));
    }

    #[test]
    fn a_nested_procedure_and_a_text_inside_a_call_are_only_a_part() {
        let inner = CodeIdentity::new(module(PROCEDURE).unwrap());
        assert_eq!(keys(2, PROCEDURE, 0, 80), [part(RunningPart::Procedure(&inner))]);
        assert_eq!(keys(1, BATCH, 0, -1), [part(RunningPart::Statement("A1B2"))]);
    }

    /// The same work each night, with another date in the text of the batch.
    #[test]
    fn a_batch_with_another_date_has_another_text_and_the_same_part() {
        let tomorrow = BATCH.replace("9A52", "9A53");
        let [today, tomorrow] = [BATCH, &tomorrow].map(|handle| keys(0, handle, 80, 160));
        assert_ne!(today[0], tomorrow[0]);
        assert_eq!(today[1], tomorrow[1]);
    }

    #[test]
    fn a_request_without_a_current_statement_has_the_key_of_its_code() {
        let identity = mssql_request_code_identity(PROCEDURE, 5).unwrap();
        let request = RunningRequest { work: RequestWork::Code(&identity), query_hash: None, client: None };
        assert_eq!(run_keys(1, request), keys(1, PROCEDURE, 0, 80));
        assert_eq!(run_keys(2, request), [], "nobody knows who called it");
        assert_eq!(run_keys(1, RunningRequest { work: RequestWork::Unnamed, ..request }), []);
    }
}
