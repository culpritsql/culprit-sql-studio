//! Which statements the plan cache has, and the texts and plans of a few of them.
//!
//! The text and the plan of one statement cost about as much as the counters of a hundred. So a read first asks for the
//! counters alone, and then takes the statements in lists, the ones that cost the server the most first. It can end
//! after any list.
use super::Limits;
use crate::plan_cache::reads::{
    cached_payload,
    cached_statements::{self, DATABASE_PREDICATE, acquisition_frame::Projection},
    relational_inputs,
};
use crate::row::{NativeRow, integer, invalid_data, narrow, signed_integer, text};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;

pub const STATEMENTS_PER_LIST: usize = 16;

/// Where the plan cache has one statement: its plan, its text and its place in the text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedStatementLocator {
    plan_handle: String,
    sql_handle: String,
    start: u32,
    end: i32,
}

impl CachedStatementLocator {
    fn decode(row: &NativeRow) -> Result<Self> {
        let handle = |name| text(row, name).ok().filter(|value| is_handle(value)).ok_or_else(invalid_data);
        Ok(Self {
            plan_handle: handle("plan_handle")?,
            sql_handle: handle("sql_handle")?,
            start: narrow(integer(row, "statement_start_offset")?)?,
            end: narrow(signed_integer(row, "statement_end_offset")?)?,
        })
    }
}

/// Only such a handle goes into the text of a parameter.
fn is_handle(value: &str) -> bool {
    value.strip_prefix("0x").is_some_and(|hex| {
        (2..=128).contains(&hex.len())
            && hex.len().is_multiple_of(2)
            && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

/// The statements of this database, the ones with the most CPU first, and how many there are.
pub struct Ranking {
    pub statements: Vec<CachedStatementLocator>,
    pub of: u64,
}

impl Ranking {
    pub fn decode(rows: &[NativeRow]) -> Result<Self> {
        let of: u64 = rows.first().map_or(Ok(0), |row| narrow(integer(row, "statements")?))?;
        let statements = rows.iter().map(CachedStatementLocator::decode).collect::<Result<Vec<_>>>()?;
        if of < statements.len() as u64 {
            return Err(invalid_data());
        }
        Ok(Self { statements, of })
    }
}

pub fn ranking_sql() -> String {
    format!(
        r#"SELECT /* culprit */ TOP (@P1) qs.plan_handle,qs.sql_handle,qs.statement_start_offset,qs.statement_end_offset,
 COUNT_BIG(*) OVER() AS statements
FROM sys.dm_exec_query_stats qs CROSS APPLY sys.dm_exec_plan_attributes(qs.plan_handle) pa
WHERE {DATABASE_PREDICATE}
ORDER BY qs.total_worker_time DESC,qs.total_logical_reads DESC,qs.plan_handle,qs.sql_handle,qs.statement_start_offset
OPTION(MAXDOP 1)"#
    )
}

/// The statements that one list asks for.
pub fn parameter(statements: &[CachedStatementLocator]) -> SqlParameter {
    let mut selectors = String::from("<statements>");
    for (ordinal, statement) in statements.iter().enumerate() {
        let CachedStatementLocator { plan_handle, sql_handle, start, end } = statement;
        selectors.push_str(&format!(
            "<statement ordinal=\"{ordinal}\" plan=\"{plan_handle}\" sql=\"{sql_handle}\" begin=\"{start}\" end=\"{end}\"/>"
        ));
    }
    selectors.push_str("</statements>");
    SqlParameter::Text(selectors)
}

/// One row for each statement that the cache still has. The text and the plan are read first, and only then which text the
/// plan belongs to. So a plan handle that was used again in between is seen.
pub fn list_sql(limits: &Limits) -> String {
    let projection = Projection::AcquisitionFrame;
    let bodies = crate::changing_modules::bodies(
        "SELECT n.value('@ordinal[1]','int'),CONVERT(varbinary(64),n.value('@sql[1]','varchar(130)'),1),\
         CONVERT(varbinary(64),n.value('@plan[1]','varchar(130)'),1),n.value('@begin[1]','int'),\
         n.value('@end[1]','int') FROM @wanted.nodes('/statements/statement') wanted(n)",
    );
    let context = projection.context_columns("qs", "qs", "qs.compilation_database_id");
    let module = relational_inputs::module_columns("qs");
    let current_types = relational_inputs::type_schema::columns();
    let current_types_relation = relational_inputs::type_schema::relation("qs");
    let statement = cached_statements::statement_expression("qs", "qs.text");
    let sql =
        cached_payload::columns("body.statement_text", "statement_bytes", "statement_text", &limits.sql.to_string());
    let plan = cached_payload::columns("qs.query_plan", "plan_bytes", "query_plan", &limits.plan.to_string());
    projection.batch(format!(
        r#"DECLARE /* culprit */ @wanted xml=CONVERT(xml,@P1);
{bodies}WITH selected AS (SELECT qs.plan_handle,qs.sql_handle,qs.statement_start_offset,qs.statement_end_offset,
 qs.creation_time,qs.plan_generation_num,qs.query_hash,qs.query_plan_hash,plan_of.database_id AS compilation_database_id,
 CONVERT(varchar(130),plan_of.sql_handle,1) AS plan_sql_handle,b.text,b.dbid,b.objectid,b.number,b.encrypted,b.query_plan,
 b.text_changing,b.plan_changing
 FROM sys.dm_exec_query_stats qs JOIN @bodies b ON b.plan_handle=qs.plan_handle AND b.sql_handle=qs.sql_handle
  AND b.begins=qs.statement_start_offset AND b.ends=qs.statement_end_offset
 CROSS APPLY(SELECT MAX(CASE WHEN attribute='dbid' THEN TRY_CONVERT(int,value) END) AS database_id,
  MAX(CASE WHEN attribute='sql_handle' THEN TRY_CONVERT(varbinary(64),value) END) AS sql_handle
  FROM sys.dm_exec_plan_attributes(qs.plan_handle) WHERE attribute IN('dbid','sql_handle')) plan_of
 WHERE plan_of.database_id=DB_ID())
SELECT /* culprit */ {context},{module},{current_types},qs.encrypted,qs.text_changing,qs.plan_changing,qs.plan_sql_handle,
 CONVERT(varchar(18),qs.query_plan_hash,1) AS query_plan_hash,{sql},{plan}
FROM selected qs OUTER APPLY(SELECT {statement} AS statement_text) body
{current_types_relation}
OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER)"#
    ))
}

/// Every statement of the cache, up to `most`, as a capture without limits of time and size reads them.
#[cfg(any(test, feature = "native-test-support"))]
pub async fn rows<R: crate::session::SqlServerSession>(
    reader: &mut R,
    limits: &Limits,
    most: usize,
) -> Result<Vec<NativeRow>> {
    let limit = crate::sql_parameter::limit_parameter(most)?;
    let ranked = reader.query(&ranking_sql(), limit, most).await.map_err(crate::session::ReadError::into_error)?;
    let mut rows = Vec::new();
    for list in Ranking::decode(&ranked)?.statements.chunks(STATEMENTS_PER_LIST) {
        let listed = reader.query(&list_sql(limits), vec![parameter(list)], list.len() * 2).await;
        rows.extend(listed.map_err(crate::session::ReadError::into_error)?);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests;
