//! One selected request/statement/plan payload owner, shared by writer and current-work investigations.
use crate::activity::reads::held::RequestLocator;
use crate::query_store::reads::payload::Payload;
use crate::row::NativeRow;
use crate::row::{boolean, invalid_data};
use crate::sql_parameter::SqlParameter;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::{ActivityKey, ActivityScopeBasis, NativeIdentity, Result};

#[derive(Clone, Copy)]
pub enum Kind {
    Writers,
    CurrentRequest,
    CurrentExecutionInputs,
}

pub fn attributes(
    ordinal: usize,
    key: &ActivityKey,
    statement: &NativeIdentity,
    plan: &NativeIdentity,
) -> Result<String> {
    let locator = RequestLocator::from_identity(statement).ok_or_else(invalid_data)?;
    let request = key.request.as_ref().ok_or_else(invalid_data)?;
    if !crate::request_work::matches_identity(key, ActivityScopeBasis::RequestDatabase, statement)
        || plan.qualifiers.get("native_object").map(String::as_str) != Some("sys.dm_exec_requests.plan_handle")
        || plan.id.is_empty()
        || plan.id.len() > 128
        || !plan.id.len().is_multiple_of(2)
        || !plan.id.bytes().all(|v| v.is_ascii_hexdigit())
        || plan.id.bytes().all(|v| v == b'0')
    {
        return Err(invalid_data());
    }
    Ok(format!(
        "ordinal=\"{ordinal}\" session=\"{}\" login=\"{}\" request=\"{}\" started=\"{}\" handle=\"{}\" begin=\"{}\" end=\"{}\" database=\"{}\" plan=\"{}\"",
        key.session.id,
        crate::sql_time::native_time(&key.session.generation)?,
        request.id,
        crate::sql_time::native_time(&request.generation)?,
        locator.handle,
        locator.start,
        locator.end,
        locator.database,
        plan.id
    ))
}
pub fn parameter(key: &ActivityKey, statement: &NativeIdentity, plan: &NativeIdentity) -> Result<SqlParameter> {
    Ok(SqlParameter::Text(format!("<requests><row {}/></requests>", attributes(0, key, statement, plan)?)))
}
pub struct Bodies {
    pub statement: Payload,
    pub plan: Payload,
}
pub fn decode(row: &NativeRow, statement: usize, plan: usize) -> Result<Bodies> {
    let read = |bytes, value, maximum, changing| {
        if changing {
            return Ok(Payload::Unavailable(PayloadUnavailable::BeingChanged));
        }
        crate::plan_cache::reads::cached_payload::read(row, bytes, value, maximum).map(|(body, _)| body)
    };
    // Only the text says whether its module is encrypted. So without the text the plan is held back as well.
    let text_changing = boolean(row, "statement_changing")?;
    let plan_changing = text_changing || boolean(row, "plan_changing")?;
    Ok(Bodies {
        statement: read("statement_bytes", "statement", statement, text_changing)?,
        plan: read("plan_bytes", "plan", plan, plan_changing)?,
    })
}
pub fn query(kind: Kind) -> String {
    let statement = crate::plan_cache::reads::cached_statements::statement_expression("r", "body.text");
    let statement_columns =
        crate::plan_cache::reads::cached_payload::columns("fragment.statement", "statement_bytes", "statement", "@P2");
    let plan_columns =
        crate::plan_cache::reads::cached_payload::columns("body.query_plan", "plan_bytes", "plan", "@P3");
    let (clock,mut columns,cache) = match kind {
        Kind::Writers => (String::new(),String::new(),String::new()),
        Kind::CurrentRequest | Kind::CurrentExecutionInputs => (
            ",@at datetime2=SYSUTCDATETIME()".into(),
            format!(",CONVERT(varchar(40),@at,126)+'Z' AS observed_at,@culprit_cache_updateability AS updateability,{}",crate::plan_cache::reads::cached_statements::selected_request_context_columns("qs","body","body.plan_dbid")),
            "\nOUTER APPLY(SELECT TOP(2) stats.plan_handle,stats.sql_handle,stats.statement_start_offset,stats.statement_end_offset,stats.creation_time,stats.plan_generation_num,stats.query_hash FROM sys.dm_exec_query_stats stats WHERE stats.plan_handle=r.plan_handle AND stats.sql_handle=r.sql_handle AND stats.statement_start_offset=r.statement_start_offset AND stats.statement_end_offset=r.statement_end_offset)qs".into(),
        ),
    };
    if matches!(kind, Kind::CurrentExecutionInputs) {
        columns.push(',');
        columns.push_str(&crate::plan_cache::reads::relational_inputs::module_columns("body"));
    }
    let path = match kind {
        Kind::Writers => "writers",
        Kind::CurrentRequest | Kind::CurrentExecutionInputs => "requests",
    };
    let sql = format!(
        r#"
DECLARE /* culprit */ @selected xml=CAST(@P1 AS xml){clock};
{bodies}SELECT /* culprit */ a.ordinal,body.encrypted,ISNULL(body.text_changing,0) AS statement_changing,
 ISNULL(body.plan_changing,0) AS plan_changing,{statement_columns},{plan_columns}{columns}
FROM @selected.nodes('/{path}/row') selected(n)
CROSS APPLY(SELECT n.value('@ordinal[1]','int') AS ordinal,n.value('@session[1]','int') AS session_id,
 n.value('@login[1]','varchar(40)') AS login_time,n.value('@request[1]','int') AS request_id,
 n.value('@started[1]','varchar(40)') AS start_time,n.value('@handle[1]','varchar(128)') AS sql_handle,
 n.value('@begin[1]','int') AS statement_start_offset,n.value('@end[1]','int') AS statement_end_offset,
 n.value('@database[1]','int') AS database_id,n.value('@plan[1]','varchar(128)') AS plan_handle) a
LEFT JOIN sys.dm_exec_sessions s ON s.session_id=a.session_id
 AND s.login_time=CAST(CONVERT(datetime2,a.login_time,126) AS datetime)
LEFT JOIN sys.dm_exec_requests r ON r.session_id=s.session_id AND r.request_id=a.request_id
 AND r.start_time=CAST(CONVERT(datetime2,a.start_time,126) AS datetime)
 AND r.database_id=DB_ID() AND r.database_id=a.database_id
 AND r.sql_handle=CONVERT(varbinary(64),a.sql_handle,2)
 AND r.plan_handle=CONVERT(varbinary(64),a.plan_handle,2)
 AND r.statement_start_offset=a.statement_start_offset AND r.statement_end_offset=a.statement_end_offset
LEFT JOIN @bodies body ON body.ordinal=a.ordinal AND r.session_id IS NOT NULL
OUTER APPLY(SELECT {statement} AS statement) fragment{cache}
OPTION(MAXDOP 1,LOOP JOIN)"#,
        bodies = crate::changing_modules::bodies(&format!(
            "SELECT n.value('@ordinal[1]','int'),CONVERT(varbinary(64),n.value('@handle[1]','varchar(128)'),2),\
             CONVERT(varbinary(64),n.value('@plan[1]','varchar(128)'),2),n.value('@begin[1]','int'),\
             n.value('@end[1]','int') FROM @selected.nodes('/{path}/row') selected(n)"
        )),
    );
    match kind {
        Kind::Writers => sql,
        Kind::CurrentRequest | Kind::CurrentExecutionInputs => {
            crate::plan_cache::reads::cached_statements::acquisition_frame::Projection::AcquisitionFrame.batch(sql)
        }
    }
}
