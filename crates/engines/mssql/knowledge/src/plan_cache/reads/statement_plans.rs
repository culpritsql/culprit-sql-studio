//! The text and the plan of each statement that an incident names, found by its handles.
//!
//! The server counts a run in sys.dm_exec_query_stats only when it has ended. A statement in its first run is missing
//! there, and that can be the one that holds the most. So the counters only add to a plan, and never decide whether the
//! cache has it. They have a statement of their own, and if it fails, the texts and the plans come without them.
use super::{
    cached_definitions::{Limits, listed},
    cached_payload,
    cached_statements::{
        self,
        acquisition_frame::{Projection, ROLE_COLUMN},
    },
    runs_missing::why_missing,
};
use crate::plan_cache::{
    definitions::{FinishedRuns, LastRun, MssqlStatementPlan},
    runtime::CachedStatementLocator,
};
use crate::query_store::reads::payload::Payload;
use crate::request_work::original::{MssqlRunsMissing, redact_showplan_payload_in};
use crate::row::{NativeRow, boolean, code, invalid_data, optional_count, optional_text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::native_time;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{Counter, Engine, Result};
use std::{collections::BTreeMap, time::Duration};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

/// The numbers of one run, each with its name in the row and its column in sys.dm_exec_query_stats. A pair is one number
/// of the row, so that the statement and its reader can't disagree about them.
const OF_THE_LAST_RUN: [(&str, &str); 5] = [
    ("last_elapsed_us", "last_elapsed_time"),
    ("last_cpu_us", "last_worker_time"),
    ("last_logical_reads", "last_logical_reads"),
    ("last_reads", "last_physical_reads"),
    ("last_rows", "last_rows"),
];

const DATABASE_DIGITS: usize = 5;

/// The statements that [`sql`] asks for, and the database of each. A question about a whole server names statements of
/// several databases.
pub fn parameters(asked: &[CachedStatementLocator]) -> Result<Vec<SqlParameter>> {
    let databases = asked.iter().map(|statement| format!("{:0DATABASE_DIGITS$}", statement.database_id)).collect();
    Ok(vec![listed::parameter(asked)?, SqlParameter::Text(databases)])
}

/// One row for each statement whose plan is still there. Nothing here sorts or hashes: that takes memory from the same
/// queue that the incident can be about.
pub fn sql(limits: &Limits) -> String {
    let bodies = listed::bodies();
    let statement = cached_statements::statement_expression("b", "b.text");
    let text =
        cached_payload::columns("body.statement_text", "statement_bytes", "statement_text", &limits.sql.to_string());
    let plan = cached_payload::columns("b.query_plan", "plan_bytes", "query_plan", &limits.plan.to_string());
    Projection::AcquisitionFrame.batch(format!(
        r#"{bodies}SELECT /* culprit */ b.ordinal AS place,plan_of.database_id,{ROLE_COLUMN},b.encrypted,b.text_changing,b.plan_changing,{text},{plan}
FROM(SELECT *,begins AS statement_start_offset,ends AS statement_end_offset FROM @bodies) b
 CROSS APPLY(SELECT MAX(CASE WHEN attribute='dbid' THEN TRY_CONVERT(int,value) END) AS database_id,
  MAX(CASE WHEN attribute='sql_handle' THEN TRY_CONVERT(varbinary(64),value) END) AS sql_handle
  FROM sys.dm_exec_plan_attributes(b.plan_handle) WHERE attribute IN('dbid','sql_handle')) plan_of
 OUTER APPLY(SELECT {statement} AS statement_text) body
WHERE plan_of.database_id=CONVERT(int,SUBSTRING(@P2,{DATABASE_DIGITS}*b.ordinal+1,{DATABASE_DIGITS})) AND plan_of.sql_handle=b.sql_handle
OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER)"#
    ))
}

/// One row for each statement with a run that has ended. It goes through the view once, whatever the number of statements,
/// and it doesn't sort or hash either.
pub fn runs_sql() -> String {
    let (wanted, each_wanted) = (listed::WANTED, listed::EACH_WANTED);
    let each = |text: fn(&str, &str) -> String| OF_THE_LAST_RUN.map(|(name, column)| text(name, column)).concat();
    let kept = each(|name, _| format!(",{name} bigint"));
    let counted = each(|_, column| format!(",qs.{column}"));
    let latest = each(|name, _| format!(",MAX({name}) AS {name}"));
    let shown = each(|name, _| format!(",last_run.{name}"));
    format!(
        r#"{wanted}DECLARE @asked TABLE(ordinal int PRIMARY KEY,sql_handle varbinary(64),plan_handle varbinary(64),begins int,ends int);
INSERT @asked {each_wanted};
DECLARE @finished TABLE(ordinal int NOT NULL,runs bigint NOT NULL,reserved bigint,used bigint,began datetime{kept});
INSERT @finished SELECT asked.ordinal,qs.execution_count,qs.max_grant_kb,qs.max_used_grant_kb,qs.last_execution_time{counted}
 FROM sys.dm_exec_query_stats qs JOIN @asked asked ON asked.plan_handle=qs.plan_handle AND asked.sql_handle=qs.sql_handle
  AND asked.begins=qs.statement_start_offset AND asked.ends=qs.statement_end_offset
 OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER);
SELECT /* culprit */ asked.ordinal AS ran_at_place,finished.runs,
 finished.reserved AS most_reserved_kb,finished.used AS most_used_kb,
 CONVERT(varchar(33),CAST(finished.began AS datetime2),126) AS last_began{shown}
FROM @asked asked
 CROSS APPLY(SELECT SUM(runs) AS runs,MAX(reserved) AS reserved,MAX(used) AS used,MAX(began) AS began
  FROM @finished WHERE ordinal=asked.ordinal) finished
 CROSS APPLY(SELECT COUNT_BIG(*) AS counted{latest} FROM @finished WHERE ordinal=asked.ordinal AND began=finished.began) last_run
WHERE finished.runs IS NOT NULL
OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER)"#
    )
}

/// The runs that have ended, by the place of their statement in the question, or why nobody knows any.
pub type Runs = std::result::Result<BTreeMap<u32, FinishedRuns>, MssqlRunsMissing>;

/// This comes before the texts and the plans, so each of them can leave with its runs. It may take as long as one
/// statement, and the read has time for more than two.
pub async fn read_runs(
    reader: &mut impl SqlServerSession,
    asked: &[CachedStatementLocator],
    time_limit: Duration,
) -> Result<Runs> {
    let connection = reader.connection_generation();
    let answer = reader.query(&runs_sql(), vec![listed::parameter(asked)?], asked.len()).await;
    let rows = match answer.map_err(ReadError::into_error) {
        Ok(rows) => rows,
        Err(error) => return why_missing(reader, connection, time_limit, error).map(Err),
    };
    let runs = rows.iter().map(|row| finished_runs(row, asked.len())).collect::<Result<BTreeMap<_, _>>>()?;
    if runs.len() == rows.len() { Ok(Ok(runs)) } else { Err(invalid_data()) }
}

fn finished_runs(row: &NativeRow, asked: usize) -> Result<(u32, FinishedRuns)> {
    let place: u32 = code(row, "ran_at_place")?;
    let found = FinishedRuns {
        runs: Counter::new(code(row, "runs")?),
        most_reserved_kibibytes: optional_count(row, "most_reserved_kb")?,
        most_used_kibibytes: optional_count(row, "most_used_kb")?,
        last: last_run(row)?,
    };
    if (place as usize) < asked && found.is_valid() { Ok((place, found)) } else { Err(invalid_data()) }
}

/// The row carries the place of its statement in the question, and nothing else that would name it.
pub fn decode(
    row: &NativeRow,
    asked: &[CachedStatementLocator],
    limits: &Limits,
    engine: Engine,
    runs: &Runs,
) -> Result<MssqlStatementPlan> {
    let place: u32 = code(row, "place")?;
    let locator = asked.get(place as usize).ok_or_else(invalid_data)?.clone();
    // Only the text says whether its module is encrypted. So without the text the plan is held back as well.
    let text_changing = boolean(row, "text_changing")?;
    let plan_changing = text_changing || boolean(row, "plan_changing")?;
    let read = |bytes, value, maximum, is_changing: bool| match is_changing {
        true => Ok((Payload::Unavailable(PayloadUnavailable::BeingChanged), None)),
        false => cached_payload::read(row, bytes, value, maximum),
    };
    let (statement, statement_bytes) = read("statement_bytes", "statement_text", limits.sql, text_changing)?;
    let (plan, plan_bytes) = read("plan_bytes", "query_plan", limits.plan, plan_changing)?;
    let found = MssqlStatementPlan {
        place,
        locator,
        statement: cached_payload::from_raw(statement, statement_bytes, limits.sql, |raw| {
            DefinitionPayload::sql_with_grammar(raw, engine.grammar())
        })?,
        plan: cached_payload::from_raw(plan, plan_bytes, limits.plan, |raw| {
            redact_showplan_payload_in(raw, engine.grammar())
        })?,
        finished_runs: runs.as_ref().ok().and_then(|runs| runs.get(&place)).cloned(),
        runs_missing: runs.as_ref().err().cloned(),
    };
    found.is_valid().then_some(found).ok_or_else(invalid_data)
}

fn last_run(row: &NativeRow) -> Result<Option<LastRun>> {
    let Some(began) = optional_text(row, "last_began")? else { return Ok(None) };
    let [elapsed_us, cpu_us, logical_reads, reads, rows_returned] =
        OF_THE_LAST_RUN.map(|(name, _)| optional_count(row, name));
    Ok(Some(LastRun {
        began_without_offset: native_time(&began)?,
        elapsed_us: elapsed_us?.ok_or_else(invalid_data)?,
        cpu_us: cpu_us?,
        logical_reads: logical_reads?,
        reads: reads?,
        rows_returned: rows_returned?,
    }))
}

#[cfg(test)]
mod tests;
