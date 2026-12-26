//! The text and the plan of each statement that an incident names, found by its handles.
//!
//! The server counts a run in sys.dm_exec_query_stats only when it has ended. A statement in its first run is missing
//! there, and that can be the one that holds the most. So the counters only add to a plan, and never decide whether the
//! cache has it.
use super::{
    cached_definitions::{Limits, listed},
    cached_payload,
    cached_statements::{
        self,
        acquisition_frame::{Projection, ROLE_COLUMN},
    },
};
use crate::plan_cache::{
    definitions::{FinishedRuns, MssqlStatementPlan},
    runtime::CachedStatementLocator,
};
use crate::query_store::reads::payload::Payload;
use crate::request_work::original::redact_showplan_payload_in;
use crate::row::{NativeRow, boolean, code, invalid_data, optional_count};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{Engine, Result};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

/// One row for each statement whose plan is still there. Nothing here sorts or hashes: that takes memory from the same
/// queue that the incident can be about.
pub fn sql(limits: &Limits) -> String {
    let bodies = listed::bodies();
    let statement = cached_statements::statement_expression("b", "b.text");
    let text =
        cached_payload::columns("body.statement_text", "statement_bytes", "statement_text", &limits.sql.to_string());
    let plan = cached_payload::columns("b.query_plan", "plan_bytes", "query_plan", &limits.plan.to_string());
    Projection::AcquisitionFrame.batch(format!(
        r#"{bodies}DECLARE @finished TABLE(ordinal int NOT NULL,runs bigint NOT NULL,reserved bigint,used bigint);
INSERT @finished SELECT b.ordinal,qs.execution_count,qs.max_grant_kb,qs.max_used_grant_kb
 FROM sys.dm_exec_query_stats qs JOIN @bodies b ON b.plan_handle=qs.plan_handle AND b.sql_handle=qs.sql_handle
  AND b.begins=qs.statement_start_offset AND b.ends=qs.statement_end_offset
 OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER);
SELECT /* culprit */ b.ordinal AS place,plan_of.database_id,{ROLE_COLUMN},finished.runs,
 finished.reserved AS most_reserved_kb,finished.used AS most_used_kb,b.encrypted,b.text_changing,b.plan_changing,{text},{plan}
FROM(SELECT *,begins AS statement_start_offset,ends AS statement_end_offset FROM @bodies) b
 CROSS APPLY(SELECT MAX(CASE WHEN attribute='dbid' THEN TRY_CONVERT(int,value) END) AS database_id,
  MAX(CASE WHEN attribute='sql_handle' THEN TRY_CONVERT(varbinary(64),value) END) AS sql_handle
  FROM sys.dm_exec_plan_attributes(b.plan_handle) WHERE attribute IN('dbid','sql_handle')) plan_of
 CROSS APPLY(SELECT SUM(runs) AS runs,MAX(reserved) AS reserved,MAX(used) AS used
  FROM @finished WHERE ordinal=b.ordinal) finished
 OUTER APPLY(SELECT {statement} AS statement_text) body
WHERE plan_of.database_id=DB_ID() AND plan_of.sql_handle=b.sql_handle
OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER)"#
    ))
}

/// The row carries the place of its statement in the question, and nothing else that would name it.
pub fn decode(
    row: &NativeRow,
    asked: &[CachedStatementLocator],
    limits: &Limits,
    engine: Engine,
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
    let finished = |runs| -> Result<_> {
        Ok(FinishedRuns {
            runs,
            most_reserved_kibibytes: optional_count(row, "most_reserved_kb")?,
            most_used_kibibytes: optional_count(row, "most_used_kb")?,
        })
    };
    let found = MssqlStatementPlan {
        place,
        locator,
        statement: cached_payload::from_raw(statement, statement_bytes, limits.sql, |raw| {
            DefinitionPayload::sql_with_grammar(raw, engine.grammar())
        })?,
        plan: cached_payload::from_raw(plan, plan_bytes, limits.plan, |raw| {
            redact_showplan_payload_in(raw, engine.grammar())
        })?,
        finished_runs: optional_count(row, "runs")?.map(finished).transpose()?,
    };
    found.is_valid().then_some(found).ok_or_else(invalid_data)
}

#[cfg(test)]
mod tests;
