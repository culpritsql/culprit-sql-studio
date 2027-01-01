use crate::activity::reads::held::fixture::{details, of_procedure, procedure, replace, waiter_row};
use crate::activity::reads::held::memory::fixture::context;
use crate::activity::reads::roster::fixture::poll;
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::request_work::compiler::reads::fixture::row as gateway;
use crate::row::{NativeRow, Val};

/// Two requests that wait for memory to compile. A client sent the text of the first, and the other one runs a procedure.
pub fn recordings() -> Vec<Answers> {
    let sql = format!("SELECT '{CUSTOMER_VALUE}'");
    let answers = |handle: Val, text| {
        let waiter = replace(&waiter_row(), &[("sql_handle", handle)]);
        let mut answers = poll(vec![waiter.clone()]);
        answers.extend([
            (&["r.session_id=@P2"] as &[_], vec![waiter]),
            (&["sys.dm_exec_sql_text("], vec![text]),
            (&["sys.dm_exec_query_optimizer_memory_gateways"], vec![gateway()]),
        ]);
        answers
    };
    vec![answers(Val::Text("AB".repeat(64)), details(0, &sql)), answers(procedure(), of_procedure(0, &sql))]
}

pub fn replies(row: Option<NativeRow>, enrich: bool) -> Vec<crate::session::ReadResult<Vec<NativeRow>>> {
    let mut replies = vec![Ok(vec![context()]), Ok(vec![row.unwrap_or_else(context)])];
    if enrich {
        replies.extend([Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")]), Ok(vec![gateway()])]);
    }
    replies.push(Ok(vec![context()]));
    replies
}
